// SPDX-License-Identifier: Apache-2.0
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/ModuleSlotTracker.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/xxhash.h"
#include "llvm/Transforms/IPO/GlobalDCE.h"
#include "llvm/Transforms/IPO/Internalize.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <algorithm>
#include <cstdlib>
#include <vector>

using namespace llvm;

namespace
{
using Functions = SmallPtrSet<Function *, 32>;

static StringRef
sourcePath (const Module &module)
{
  StringRef path = module.getSourceFileName ();
  size_t root = path.rfind ("/src/");
  if (root != StringRef::npos)
    return path.drop_front (root + 5);
  path.consume_front ("src/");
  return path;
}

static std::string
entityPrefix (const Module &module, const Function *fn)
{
  std::string cpu;
  for (StringRef attr : { "target-cpu", "target-features" })
    if (fn && fn->hasFnAttribute (attr))
      cpu += fn->getFnAttribute (attr).getAsString ();
  return (sourcePath (module) + "@" + utohexstr (xxHash64 (cpu)) + ":").str ();
}

static std::string
functionName (const Function &fn)
{
  return (entityPrefix (*fn.getParent (), &fn) + fn.getName ()).str ();
}

static std::string
abiAttributes (AttributeSet attrs)
{
  std::string text;
  for (auto attr : attrs)
    if (attr.hasAttribute (Attribute::SExt) || attr.hasAttribute (Attribute::ZExt) ||
	attr.hasAttribute (Attribute::ByVal) || attr.hasAttribute (Attribute::StructRet) ||
	attr.hasAttribute (Attribute::ByRef) || attr.hasAttribute (Attribute::InReg))
      text += " " + attr.getAsString ();
  return text;
}

static std::string
signature (const Function &fn)
{
  std::string text;
  raw_string_ostream stream (text);
  fn.getFunctionType ()->print (stream);
  auto attrs = fn.getAttributes ();
  stream << abiAttributes (attrs.getRetAttrs ());
  for (const auto &arg : fn.args ())
    {
      auto abi = abiAttributes (attrs.getParamAttrs (arg.getArgNo ()));
      if (!abi.empty ())
	stream << " arg" << arg.getArgNo () << abi;
    }
  return text;
}

// Keep the inventory in the linked image even with -Wl,--gc-sections.
static void
inventory (Module &module, StringRef rows)
{
  if (rows.empty ())
    return;
  auto *data = ConstantDataArray::getString (module.getContext (), rows);
  auto *section = new GlobalVariable (module, data->getType (), true, GlobalValue::PrivateLinkage,
				      data, "vpp.patch.inventory");
  section->setSection (".vpp_livepatch");
  section->setAlignment (Align (1));
  appendToUsed (module, { section });
}

static std::string
buildRecord (Module &module)
{
#ifdef VPP_PATCH_BUILD
  return "build\t" + sourcePath (module).str () + "\t" VPP_PATCH_BUILD "\n";
#else
  return {};
#endif
}

static void
collectHooks (Module &module, Functions &hooks)
{
  for (StringRef name : { "llvm.global_ctors", "llvm.global_dtors" })
    if (auto *list = module.getNamedGlobal (name))
      for (auto &element : list->getInitializer ()->operands ())
	{
	  auto *address = cast<Constant> (element.get ())->getAggregateElement (1u);
	  if (address)
	    if (auto *fn = dyn_cast<Function> (address->stripPointerCasts ()))
	      hooks.insert (fn);
	}
}

static StringRef
nodeName (const GlobalVariable *registration, const Function &fn)
{
  if (!registration || !registration->hasInitializer () || fn.isVarArg () ||
      fn.getCallingConv () != CallingConv::C || fn.arg_size () != 3 ||
      !fn.getReturnType ()->isIntegerTy (fn.getParent ()->getDataLayout ().getPointerSizeInBits ()))
    return "-";
  for (const auto &arg : fn.args ())
    if (!arg.getType ()->isPointerTy ())
      return "-";

  // The first six fields of vlib_node_registration_t end in name, sibling,
  // index and type. Processes and scheduler nodes cannot be replaced.
  auto *fields = registration->getInitializer ();
  auto *layout = dyn_cast<StructType> (fields->getType ());
  if (!layout || layout->getNumElements () < 6)
    return "-";
  auto *type = dyn_cast_or_null<ConstantInt> (fields->getAggregateElement (5u));
  auto *name = fields->getAggregateElement (2u);
  StringRef text;
  if (!type || type->getValue ().ugt (2) || !name || !name->getType ()->isPointerTy () ||
      !getConstantStringInfo (name, text) || text.empty () ||
      text.find_first_of ("\r\n\t") != StringRef::npos)
    return "-";
  return text;
}

static void
collectNodes (Module &module, Functions &nodes)
{
  for (auto &global : module.globals ())
    {
      if (!global.hasInitializer () || !global.getValueType ()->isStructTy ())
	continue;
      // VLIB_NODE_FN and VLIB_REGISTER_NODE both put the dispatch function first.
      auto [base, variant] = global.getName ().rsplit ("_fn_registration");
      bool direct =
	module.getFunction (("__vlib_add_node_registration_" + global.getName ()).str ());
      if (!direct &&
	  (base == global.getName () || (!variant.empty () && !variant.starts_with ("_"))))
	continue;
      auto *entry = global.getInitializer ()->getAggregateElement (0u);
      if (!entry || !entry->getType ()->isPointerTy ())
	continue;
      auto *fn = dyn_cast<Function> (entry->stripPointerCasts ());
      if (!fn || fn->isDeclarationForLinker ())
	continue;
      auto *registration = direct ? &global : module.getNamedGlobal (base);
      auto name = nodes.insert (fn).second ? nodeName (registration, *fn) : StringRef ("-");
      fn->addFnAttr ("vpp-patch-node", name);
    }
}

static void
collectSuspending (Module &module, Functions &suspending)
{
  SmallVector<Function *> pending;
  for (auto &fn : module)
    {
      auto name = fn.getName ();
      if (fn.hasFnAttribute (Attribute::ReturnsTwice) || name.contains ("setjmp") ||
	  name.contains ("longjmp") || name.starts_with ("vlib_process_wait") ||
	  name.starts_with ("vlib_process_suspend") || name.starts_with ("vlib_process_yield"))
	pending.push_back (&fn);
    }
  while (!pending.empty ())
    {
      auto *callee = pending.pop_back_val ();
      if (!suspending.insert (callee).second)
	continue;
      for (auto *user : callee->users ())
	if (auto *call = dyn_cast<CallBase> (user))
	  if (call->getCalledFunction () == callee)
	    pending.push_back (call->getFunction ());
    }
}

class Exclusions
{
  Functions hooks, suspending, nodes;

public:
  explicit Exclusions (Module &module)
  {
    collectHooks (module, hooks);
    collectNodes (module, nodes);
    collectSuspending (module, suspending);
  }

  StringRef
  reason (Function &fn) const
  {
    if (hooks.contains (&fn))
      return "initializer";
    if (suspending.contains (&fn) || fn.isPresplitCoroutine ())
      return "suspension";
    if (nodes.contains (&fn))
      return "node";
    if (fn.getName ().starts_with ("vpp_patch_") || fn.getName ().starts_with ("vlib_patch_") ||
	fn.getName ().starts_with ("vlib_maintenance_") || fn.getName () == "main")
      return "runtime";
    if (fn.hasFnAttribute (Attribute::AlwaysInline))
      return "inline";
    if (fn.isVarArg () || fn.getCallingConv () != CallingConv::C ||
	fn.hasFnAttribute (Attribute::Naked) || fn.doesNotReturn () || fn.hasPersonalityFn ())
      return "calling convention";
    if (fn.hasFnAttribute (Attribute::Memory) || fn.isSpeculatable ())
      return "memory contract";
    for (const auto &arg : fn.args ())
      if (arg.hasAttribute (Attribute::InAlloca) || arg.hasAttribute (Attribute::Preallocated) ||
	  arg.hasAttribute (Attribute::SwiftSelf) || arg.hasAttribute (Attribute::SwiftError) ||
	  arg.hasAttribute (Attribute::SwiftAsync) || arg.hasAttribute (Attribute::Nest))
	return "argument convention";
    return {};
  }
};

class Registry
{
  Module &module;
  StructType *recordType;
  IRBuilder<> init, fini;

  void
  createHook (IRBuilder<> &builder, bool registering)
  {
    auto *hook = Function::Create (FunctionType::get (builder.getVoidTy (), false),
				   GlobalValue::InternalLinkage,
				   registering ? "vpp.patch.init" : "vpp.patch.fini", module);
    auto *block = BasicBlock::Create (module.getContext (), "entry", hook);
    builder.SetInsertPoint (block);
    builder.SetInsertPoint (builder.CreateRetVoid ());
    if (registering)
      appendToGlobalCtors (module, hook, 65535);
    else
      appendToGlobalDtors (module, hook, 65535);
  }

public:
  explicit Registry (Module &module)
      : module (module), init (module.getContext ()), fini (module.getContext ())
  {
    auto *ptr = init.getPtrTy ();
    recordType = StructType::get (ptr, ptr, init.getInt32Ty (), ptr);
    createHook (init, true);
    createHook (fini, false);
  }

  GlobalVariable *
  add (StringRef name, StringRef abi)
  {
    auto *nullPtr = ConstantPointerNull::get (init.getPtrTy ());
    auto *data = ConstantStruct::get (recordType, init.CreateGlobalString (name),
				      init.CreateGlobalString (abi), init.getInt32 (0), nullPtr);
    auto *record = new GlobalVariable (module, recordType, false, GlobalValue::InternalLinkage,
				       data, "vpp.patch.function");
    auto *hookType = FunctionType::get (init.getVoidTy (), { init.getPtrTy () }, false);
    init.CreateCall (module.getOrInsertFunction ("vpp_patch_register", hookType), { record });
    fini.CreateCall (module.getOrInsertFunction ("vpp_patch_unregister", hookType), { record });
    return record;
  }
};

static void
callReplacement (IRBuilder<> &builder, Function &fn, Value *target,
		 CallingConv::ID convention = CallingConv::C)
{
  SmallVector<Value *> args;
  SmallVector<AttributeSet> attributes;
  for (auto &arg : fn.args ())
    {
      args.push_back (&arg);
      attributes.push_back (fn.getAttributes ().getParamAttrs (arg.getArgNo ()));
    }
  auto *call = builder.CreateCall (fn.getFunctionType (), target, args);
  call->setCallingConv (convention);
  call->setAttributes (
    AttributeList::get (fn.getContext (), {}, fn.getAttributes ().getRetAttrs (), attributes));
  if (fn.getReturnType ()->isVoidTy ())
    builder.CreateRetVoid ();
  else
    builder.CreateRet (call);
}

// Only surviving entry points are redirected. Inlined calls remain unchanged.
static void
instrument (Function &fn, GlobalVariable *record)
{
  fn.removeFnAttr (Attribute::Memory);
  fn.removeFnAttr (Attribute::Speculatable);
  auto &context = fn.getContext ();
  auto &entry = fn.getEntryBlock ();
  auto *original = entry.splitBasicBlock (entry.getFirstNonPHIOrDbgOrAlloca (), "original");
  entry.getTerminator ()->eraseFromParent ();
  auto *lookup = BasicBlock::Create (context, "patch.lookup", &fn);
  auto *replace = BasicBlock::Create (context, "patch.call", &fn);
  IRBuilder<> builder (&entry);
  auto *ptr = builder.getPtrTy ();
  auto *tls = cast<GlobalVariable> (fn.getParent ()->getOrInsertGlobal ("vpp_patch_slots", ptr));
  tls->setThreadLocal (true);
  auto *slots = builder.CreateLoad (ptr, tls);
  builder.CreateCondBr (builder.CreateIsNull (slots), original, lookup);
  builder.SetInsertPoint (lookup);
  auto *field = builder.CreateStructGEP (record->getValueType (), record, 2);
  auto *index = builder.CreateLoad (builder.getInt32Ty (), field);
  auto *target = builder.CreateLoad (ptr, builder.CreateGEP (ptr, slots, index));
  builder.CreateCondBr (builder.CreateIsNull (target), original, replace);
  builder.SetInsertPoint (replace);
  if (auto *scope = fn.getSubprogram ())
    builder.SetCurrentDebugLocation (DILocation::get (context, scope->getLine (), 0, scope));
  callReplacement (builder, fn, target);
}

static bool
skipModule (Module &module)
{
  auto path = sourcePath (module);
  return path.starts_with ("vlib/livepatch/") || path == "vlib/maintenance.c" ||
	 path == "vppinfra/livepatch.c";
}

// Identify node registrations, constructors and suspension paths before they
// disappear during inlining, and preserve the original ABI for comparison.
struct ClassifyEntries : PassInfoMixin<ClassifyEntries>
{
  PreservedAnalyses
  run (Module &module, ModuleAnalysisManager &)
  {
    if (skipModule (module))
      return PreservedAnalyses::all ();
    Exclusions exclusions (module);
    for (auto &fn : module)
      {
	if (fn.isDeclarationForLinker ())
	  continue;
	auto reason = exclusions.reason (fn);
	if (reason.empty () || reason == "node")
	  fn.addFnAttr ("vpp-patch-abi", signature (fn));
	if (!reason.empty ())
	  fn.addFnAttr ("vpp-patch-exclude", reason);
      }
    return PreservedAnalyses::none ();
  }
};

static StringRef
exclusion (const Function &fn)
{
  StringRef reason;
  if (fn.hasFnAttribute ("vpp-patch-exclude"))
    reason = fn.getFnAttribute ("vpp-patch-exclude").getValueAsString ();
  if (!reason.empty () && reason != "node")
    return reason;
  if (!fn.hasFnAttribute ("vpp-patch-abi") ||
      (fn.getCallingConv () != CallingConv::C && fn.getCallingConv () != CallingConv::Fast) ||
      fn.getFnAttribute ("vpp-patch-abi").getValueAsString () != signature (fn))
    return "optimized ABI";
  return reason;
}

static void
collectInlineUsers (Function &fn, StringRef name, std::string &rows)
{
  SmallPtrSet<const DISubprogram *, 16> seen;
  for (auto &inst : instructions (fn))
    for (auto *loc = inst.getDebugLoc ().get (); loc && loc->getInlinedAt ();
	 loc = loc->getInlinedAt ())
      {
	auto *callee = loc->getScope ()->getSubprogram ();
	if (callee && seen.insert (callee).second)
	  rows += ("inline\t" + name + "\t" + callee->getName () + "\n").str ();
      }
}

static const ConstantDataArray *
privateString (const GlobalVariable &global)
{
  if (!global.hasPrivateLinkage () || !global.isConstant () || !global.hasInitializer ())
    return nullptr;
  auto *data = dyn_cast<ConstantDataArray> (global.getInitializer ());
  return data && data->isString () ? data : nullptr;
}

// String literals often retain their IR names when edited. Include their bytes
// in the using function or initializer, not as independently patchable state.
static void
appendStrings (const Value *value, raw_ostream &stream)
{
  if (auto *global = dyn_cast<GlobalVariable> (value))
    {
      if (auto *data = privateString (*global))
	stream << " literal " << data->getNumElements () << ':' << data->getAsString ();
      return;
    }
  if (auto *constant = dyn_cast<Constant> (value))
    if (!isa<GlobalValue> (value))
      for (const auto &operand : constant->operands ())
	appendStrings (operand, stream);
}

static std::string
debugLayout (const DICompositeType &type)
{
  std::string text;
  raw_string_ostream stream (text);
  stream << "debug " << unsigned (type.getTag ()) << ' ' << type.getName () << ' '
	 << type.getSizeInBits () << ' ' << type.getAlignInBits ();
  for (const auto *element : type.getElements ())
    {
      auto *member = dyn_cast_or_null<DIDerivedType> (element);
      if (!member || member->getTag () != dwarf::DW_TAG_member)
	continue;
      stream << ';' << member->getName () << ' ' << member->getOffsetInBits () << ' '
	     << member->getSizeInBits () << ' ' << member->getAlignInBits ();
      if (auto *base = member->getBaseType ())
	stream << ' ' << unsigned (base->getTag ()) << ' ' << base->getName ();
    }
  return text;
}

// Opaque pointer signatures do not describe the layout of the objects they
// point to. Debug records also reveal swaps of equally sized struct fields.
static std::string
layoutDigest (Module &module)
{
  std::vector<std::string> records;
  for (auto *type : module.getIdentifiedStructTypes ())
    {
      if (!type->isSized ())
	continue;
      const auto *layout = module.getDataLayout ().getStructLayout (type);
      std::string record;
      raw_string_ostream stream (record);
      stream << "ir " << type->getName () << ' ' << layout->getAlignment ().value () << ' '
	     << layout->getSizeInBits ().getKnownMinValue ();
      for (unsigned index = 0; index < type->getNumElements (); index++)
	{
	  stream << ';' << layout->getElementOffsetInBits (index).getKnownMinValue () << ' ';
	  type->getElementType (index)->print (stream, false, true);
	}
      records.push_back (record);
    }
  DebugInfoFinder finder;
  finder.processModule (module);
  for (auto *entry : finder.types ())
    {
      auto *type = dyn_cast<DICompositeType> (entry);
      if (type && !type->isForwardDecl () &&
	  (type->getTag () == dwarf::DW_TAG_structure_type ||
	   type->getTag () == dwarf::DW_TAG_union_type))
	records.push_back (debugLayout (*type));
    }
  std::sort (records.begin (), records.end ());
  std::string text = module.getDataLayoutStr ();
  for (const auto &record : records)
    text += "\n" + record;
  return utohexstr (xxHash64 (text));
}

static void
recordGlobals (Module &module, ModuleSlotTracker &slots, std::string &rows)
{
  const Function *first = nullptr;
  for (const auto &fn : module)
    if (!fn.isDeclarationForLinker ())
      {
	first = &fn;
	break;
      }
  auto prefix = entityPrefix (module, first);
  rows += "layout\t" + prefix + "layout\t" + layoutDigest (module) + "\n";
  for (auto &global : module.globals ())
    {
      if (global.isDeclarationForLinker () || privateString (global) ||
	  global.getName () == "llvm.used" || global.getName () == "llvm.compiler.used")
	continue;
      std::string text;
      raw_string_ostream stream (text);
      stream << global.getLinkage () << ' ' << global.isConstant () << ' '
	     << global.getThreadLocalMode () << ' ' << global.getSection () << ' '
	     << global.getAlign ().valueOrOne ().value () << ' ';
      global.getValueType ()->print (stream);
      global.getInitializer ()->printAsOperand (stream, true, slots);
      appendStrings (global.getInitializer (), stream);
      rows += ("global\t" + prefix + global.getName () + "\t" + utohexstr (xxHash64 (text)) + "\n")
		.str ();
    }
}

// Using Instruction::print for every instruction rescans the module's
// global objects each time. Serialize operands with one shared slot tracker.
static void
appendProperties (const Instruction &inst, raw_ostream &stream)
{
  stream << inst.getOpcodeName () << ' ' << inst.getRawSubclassOptionalData () << ' ';
  inst.getType ()->print (stream);
  if (auto *cmp = dyn_cast<CmpInst> (&inst))
    stream << cmp->getPredicate ();
  if (auto *gep = dyn_cast<GetElementPtrInst> (&inst))
    gep->getSourceElementType ()->print (stream);
  if (auto *alloc = dyn_cast<AllocaInst> (&inst))
    {
      alloc->getAllocatedType ()->print (stream);
      stream << alloc->getAlign ().value ();
    }
  if (auto *call = dyn_cast<CallBase> (&inst))
    {
      stream << call->getCallingConv ();
      call->getFunctionType ()->print (stream);
      call->getAttributes ().print (stream);
    }
  if (auto *load = dyn_cast<LoadInst> (&inst))
    stream << load->getAlign ().value () << toIRString (load->getOrdering ());
  if (auto *store = dyn_cast<StoreInst> (&inst))
    stream << store->getAlign ().value () << toIRString (store->getOrdering ());
  if (auto *fence = dyn_cast<FenceInst> (&inst))
    stream << toIRString (fence->getOrdering ());
  if (auto *rmw = dyn_cast<AtomicRMWInst> (&inst))
    stream << rmw->getOperation () << toIRString (rmw->getOrdering ());
  if (auto *exchange = dyn_cast<AtomicCmpXchgInst> (&inst))
    stream << exchange->isWeak () << toIRString (exchange->getSuccessOrdering ())
	   << toIRString (exchange->getFailureOrdering ());
  if (auto scope = getAtomicSyncScopeID (&inst))
    stream << ' ' << unsigned (*scope);
  if (auto *shuffle = dyn_cast<ShuffleVectorInst> (&inst))
    for (int lane : shuffle->getShuffleMask ())
      stream << ' ' << lane;
  if (auto *extract = dyn_cast<ExtractValueInst> (&inst))
    for (unsigned index : extract->getIndices ())
      stream << ' ' << index;
  if (auto *insert = dyn_cast<InsertValueInst> (&inst))
    for (unsigned index : insert->getIndices ())
      stream << ' ' << index;
  stream << ' ' << inst.isVolatile ();
}

static std::string
bodyDigest (const Function &fn, ModuleSlotTracker &slots)
{
  std::string text;
  raw_string_ostream stream (text);
  slots.incorporateFunction (fn);
  stream << signature (fn) << ' ' << fn.getCallingConv () << '\n';
  for (const auto &inst : instructions (fn))
    {
      if (&inst == &inst.getParent ()->front ())
	inst.getParent ()->printAsOperand (stream, true, slots);
      if (inst.isDebugOrPseudoInst ())
	continue;
      appendProperties (inst, stream);
      for (const auto &operand : inst.operands ())
	{
	  stream << ' ';
	  operand->printAsOperand (stream, true, slots);
	  appendStrings (operand, stream);
	}
      if (auto *phi = dyn_cast<PHINode> (&inst))
	for (const auto *block : phi->blocks ())
	  block->printAsOperand (stream, true, slots);
      stream << '\n';
    }
  return utohexstr (xxHash64 (text));
}

struct PatchEntries : PassInfoMixin<PatchEntries>
{
  PreservedAnalyses
  run (Module &module, ModuleAnalysisManager &)
  {
    if (skipModule (module))
      return PreservedAnalyses::all ();
    auto rows = buildRecord (module);
    SmallVector<Function *> entries;
    ModuleSlotTracker slots (&module);
    recordGlobals (module, slots, rows);
    for (auto &fn : module)
      {
	if (fn.isDeclarationForLinker () || fn.getName ().starts_with ("vpp.patch."))
	  continue;
	auto reason = exclusion (fn);
	auto name = functionName (fn);
	rows += "body\t" + name + "\t" + bodyDigest (fn, slots) + "\n";
	collectInlineUsers (fn, name, rows);
	if (reason == "node")
	  rows += "node\t" + name + "\t" +
		  fn.getFnAttribute ("vpp-patch-node").getValueAsString ().str () + "\n";
	else if (!reason.empty ())
	  rows += "excluded\t" + name + "\t" + reason.str () + "\n";
	else
	  {
	    rows += "function\t" + name + "\t" + signature (fn) + "\n";
	    entries.push_back (&fn);
	  }
      }
    if (!entries.empty ())
      {
	Registry registry (module);
	for (auto *fn : entries)
	  instrument (*fn, registry.add (functionName (*fn), signature (*fn)));
      }
    inventory (module, rows);
    return PreservedAnalyses::none ();
  }
};

// Preserve the optimizer's original view of the translation unit. Only after
// inlining and ABI analysis do we isolate the selected bodies for the patch.
struct ExtractCallers : PassInfoMixin<ExtractCallers>
{
  StringMap<std::string> targets;

  explicit ExtractCallers (StringRef request)
  {
    while (!request.empty ())
      {
	auto [line, remaining] = request.split ('\n');
	auto [name, symbol] = line.split ('\t');
	targets[name] = symbol.str ();
	request = remaining;
      }
  }

  static Function *
  expose (Function &fn, StringRef symbol)
  {
    // The optimized body may use fastcc. Keep all calls to it unchanged and
    // expose a separate C entry with the ABI expected by the dispatch slot.
    auto *entry = Function::Create (fn.getFunctionType (), GlobalValue::ExternalLinkage, symbol,
				    fn.getParent ());
    entry->setVisibility (GlobalValue::HiddenVisibility);
    entry->setAttributes (fn.getAttributes ());
    IRBuilder<> builder (BasicBlock::Create (fn.getContext (), "entry", entry));
    callReplacement (builder, *entry, &fn, fn.getCallingConv ());
    return entry;
  }

  static void
  checkDependencies (Module &module, const Functions &selected)
  {
    for (auto &global : module.globals ())
      if (global.hasInitializer () && (!global.isConstant () || global.isThreadLocal ()))
	module.getContext ().emitError ("live patch depends on local state: " + global.getName ());
    for (auto &fn : module)
      {
	if (fn.isDeclaration () || selected.contains (&fn))
	  continue;
	auto reason = exclusion (fn);
	if (reason == "initializer")
	  module.getContext ().emitError ("live patch calls initializer: " + fn.getName ());
	// A private copy would bypass later patches to the original entry.
	if (reason.empty () || reason == "node")
	  module.getContext ().emitError ("live patch depends on unselected entry: " +
					  fn.getName ());
      }
  }

  PreservedAnalyses
  run (Module &module, ModuleAnalysisManager &manager)
  {
    if (!module.getModuleInlineAsm ().empty () || !module.alias_empty () || !module.ifunc_empty ())
      {
	module.getContext ().emitError ("cannot isolate live patch with assembly or aliases");
	return PreservedAnalyses::all ();
      }
    Functions entries, selected;
    auto rows = buildRecord (module);
    for (auto &fn : module)
      {
	if (fn.isDeclarationForLinker ())
	  continue;
	auto name = functionName (fn);
	auto found = targets.find (name);
	if (found == targets.end ())
	  continue;
	auto reason = exclusion (fn);
	bool node =
	  reason == "node" && fn.getFnAttribute ("vpp-patch-node").getValueAsString () != "-";
	if (node)
	  reason = {};
	if (module.getNamedValue (found->second))
	  reason = "replacement symbol already exists";
	if (!reason.empty ())
	  {
	    module.getContext ().emitError ("cannot extract " + name + ": " + reason.str ());
	    return PreservedAnalyses::all ();
	  }
	selected.insert (&fn);
	entries.insert (expose (fn, found->second));
	rows += "replacement\t" + name + "\t" + (node ? "node" : signature (fn)) + "\n";
      }
    for (StringRef name : { "llvm.global_ctors", "llvm.global_dtors", "llvm.used",
			    "llvm.compiler.used", "llvm.global.annotations" })
      if (auto *list = module.getNamedGlobal (name))
	list->eraseFromParent ();
    internalizeModule (module, [&] (const GlobalValue &value) {
      const auto *fn = dyn_cast<Function> (&value);
      return fn && entries.contains (fn);
    });
    GlobalDCEPass ().run (module, manager);
    selected.insert (entries.begin (), entries.end ());
    checkDependencies (module, selected);
    inventory (module, rows);
    return PreservedAnalyses::none ();
  }
};
} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo
llvmGetPassPluginInfo ()
{
  return {
    LLVM_PLUGIN_API_VERSION, "vpp-livepatch", LLVM_VERSION_STRING,
    [] (PassBuilder &builder) {
      builder.registerPipelineStartEPCallback (
	[] (ModulePassManager &passes, OptimizationLevel) { passes.addPass (ClassifyEntries ()); });
      builder.registerOptimizerLastEPCallback ([] (ModulePassManager &passes, OptimizationLevel) {
	if (const char *targets = std::getenv ("VPP_LIVEPATCH_REBUILD"))
	  {
	    passes.addPass (ExtractCallers (targets));
	    return;
	  }
	passes.addPass (PatchEntries ());
      });
    }
  };
}
