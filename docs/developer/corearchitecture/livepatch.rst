.. _livepatch:

Live patching and interface recovery
====================================

VPP accepts maintenance requests on the main thread. Each request returns
a job ID. The main thread executes one job at a time, including migration
and acknowledgement waits. Submission can succeed before the job fails.
Use the CLI history or the binary API to check completion.

Build and provision a patchable VPP
-----------------------------------

Interface recovery is built into VNET. Native Linux builds enable live
patching by default except for GCC coverage and host-tools-only builds.
Use ``-DVPP_ENABLE_LIVEPATCH=OFF`` to opt out or to update an existing
CMake cache explicitly. Cross builds default to recovery only.
Use Linux, Clang 19, LLVM 19.1 development libraries, OpenSSL with Ed25519
support, binutils and Python 3.9 or later. In a prepared build environment
run the following commands from the repository root::

  export CC=clang-19 CXX=clang++-19
  export VPP_EXTRA_CMAKE_ARGS="-DLLVM_DIR=/usr/lib/llvm-19/lib/cmake/llvm"
  make build-release
  build=build-root/build-vpp-native/vpp
  tool=src/tools/vpp-livepatch/vpp-livepatch
  "$tool" inventory "$build/bin/vpp" > vpp-inventory.jsonl

Archive the complete build directory, source tree and dependencies at
their original paths. A clean Git checkout records ``livepatch-commit`` at
configuration. Each CMake configuration of an
instrumented tree generates a new ID. Use a clean configuration for each
production release. A subsequent incremental compile alone does not generate
a new identity. Check the running ID with ``show livepatch``.

The option disables VPP library link-time optimization. Each instrumented C
entry checks a thread-local table. With active function patches the table
uses one pointer per registered entry plus slot zero. Static graph nodes
use their existing runtime function pointer. Each main loop checks the
published generation even in a recovery-only build. Each participating
device also checks isolation on its I/O paths. Measure the cost on the
deployment CPU before rollout.

Place an Ed25519 public key named ``trusted.pem`` in a dedicated local
directory. Restrict write access to the deployment operator. Keep the private
signing key offline. Add the following stanza to startup.conf and start
the instrumented VPP once::

  livepatch { directory /etc/vpp/livepatch }

Without a configured directory VPP rejects package loads. A trusted signer
can execute native code with the privileges of VPP. Review the source and
the build environment before signing.

Build for a target commit
-------------------------

Use a trusted signing environment with the dependencies of the target
build. Generate an Ed25519 key once if an existing signing key is unavailable.
Store it outside the checkout. Install only the public key on the VPP host::

  umask 077
  openssl genpkey -algorithm ED25519 -out /secure/signing.pem
  openssl pkey -in /secure/signing.pem -pubout -out /secure/trusted.pem

Set the target to the full or abbreviated hexadecimal commit ID of the
deployed version. Edit the current checkout to contain the fixes, including
any uncommitted edits, and run from its root::

  export LIVEPATCH_SIGNING_KEY=/secure/signing.pem
  export LIVEPATCH_BUILD_DIR=/archive/build-vpp-native/vpp
  targetVersionCommit=$(cat "$LIVEPATCH_BUILD_DIR/livepatch-commit")
  make livepatch "$targetVersionCommit"

The build directory must match the commit. Without an explicit directory
the tool looks for a unique matching release, debug or cached target build.
If none exists, it exports the commit and builds a separate release under
``build-root/build-livepatch/targets/<commit>/``. This requires a full build
and creates a new identity. Its package works only with that new image.
For an existing deployment always select its original build and compare
the report's ``build_id`` with ``show livepatch``. A target predating the
runtime must first be provisioned with an instrumented image.

The tool snapshots changed C files and headers under ``src/``, uses Ninja
dependencies to identify header users and replays the target compile commands
with Clang file overlays. It compares the original object inventory with the
target replay, then selects changed compiled bodies including inline callers.
Each ordinary function keeps its CPU variant. Static nodes use the corrected
default implementation for all CPUs until rollback. A variant-only node
change requires a manual patch.

The default output directory is ``build-root/build-livepatch/``. Override it
with ``LIVEPATCH_OUTPUT_DIR``. Read ``<full-commit>.json`` for the target,
changed entries, variants, rejection reasons and the successful package path
``fix-<commit-prefix>-<build-id>-<source-digest>.patch``. The commit and
source digest use their first 12 hexadecimal digits. The full build ID keeps
packages for different builds of the same commit separate. Deploy only the
package named in a successful report. Archive the report with each release
because the next invocation for that commit replaces it.

Automatic packaging rejects added or deleted source files, unsupported
build or API edits under ``src/``, changed registrations, global data,
detected structure layout differences, missing functions and incompatible
signatures. Extraction also rejects a local copy of a patchable function
or node outside the target list. Such a copy would bypass subsequent patches
to that entry. Review the report and application semantics before deployment.
The compiler inventory cannot prove state compatibility or availability of
plugin-private symbols. Use the SDK for migrations or explicit dependencies.

Build a manual patch
--------------------

Use ``show livepatch functions [substring]`` for loaded targets. The offline
inventory accepts multiple executables, libraries or plugins. It reports
the image, source path, CPU feature hash, symbol, LLVM signature or exclusion
reason, build identity and inlining records available from debug metadata.
A function name must resolve uniquely. The first version validation freezes
the function registry. Modules registered later run their original code.

The patch SDK is ``vlib/livepatch/patch.h``. A package exports one
``vpp_livepatch_descriptor``. The following complete example forwards GRE
frames to the selected implementation and can be used to exercise deployment
with the GRE plugin loaded. Save it as gre-probe.c.

.. code-block:: c

   #include <vlib/livepatch/patch.h>

   static uintptr_t
   forward (struct vlib_main_t *vm, struct vlib_node_runtime_t *node,
            struct vlib_frame_t *frame)
   {
     return vlib_patch_call_original (vm, node, frame);
   }

   static const vpp_patch_target_t targets[] = {
     { "gre4-input", "node", forward },
     { "gre6-input", "node", forward },
   };

   const vpp_patch_t vpp_livepatch_descriptor = {
     .abi = VPP_LIVEPATCH_ABI,
     .id = "gre-probe",
     .build = VPP_PATCH_BUILD,
     .targets = targets,
     .count = 2,
   };

Build on the signing host and deliver only the resulting package to the
configured directory::

  "$tool" build --source gre-probe.c -I src --build-id "$build/livepatch-build-id" \
    --key signing.pem --output gre-probe.patch

For ordinary functions copy the full name and signature from the inventory.
Supply a replacement with the exact C ABI and CPU requirements. A manual
descriptor declares the signature. The operator must verify that the actual
function matches that declaration. The loader accepts static node names with
the signature ``node`` and excludes process, scheduler and recycled interface
nodes. Keep the node's frame layout, next indices, trace data and errors
compatible. Do not register plugins, nodes or API handlers in a package.

To repair an inlined helper, edit the source in a matching build workspace,
then pass all affected original images. For example, for a helper called
``increment`` in an instrumented library::

  "$tool" inventory --inline increment library.so
  "$tool" rebuild --inline increment --id fix-increment -I src \
    --compile-commands "$build/compile_commands.json" \
    --build-id "$build/livepatch-build-id" --key signing.pem \
    --output fix-increment.patch library.so

Rebuilding selects surviving callers recorded in the supplied images and
reuses the original compilation commands. It rejects ambiguous targets,
changed signatures, node callers and retained mutable local definitions.
Inspect coverage for each CPU variant. Independently compiled uses, missing
debug records, assembler and calls through external libraries need separate
review. Explicitly patch an out-of-line copy when one also exists.

The signed bytes consist of the 32-byte ASCII build ID followed by a
freestanding ELF64 shared object. A 64-byte Ed25519 signature precedes the
payload. A helper thread reads, verifies and loads the package while
the maintenance process yields. After a 60-second deadline the job fails.
Other maintenance continues. VPP rejects new loads while the previous
helper is still working. The helper discards its own late result.
The loader limits the complete package to 64 MiB, checks the
signature and build ID before loading a sealed in-memory copy and rejects
dynamic initialization, termination and library dependencies. VPP keeps
executed images resident until exit. The image and per-package target
limits are each 256. Removing a patch releases its catalogue entry.

Activate and roll back
----------------------

Wait for each job to finish before relying on the result::

  livepatch load gre-probe.patch
  livepatch validate gre-probe
  livepatch enable gre-probe
  show livepatch
  show livepatch gre-probe details
  show livepatch history
  livepatch revert gre-probe
  livepatch remove gre-probe

The load argument is a basename. Other operations use the signed ID.
The optional null-terminated ``requires_ids`` list names prerequisites.
Enable prerequisites first and revert dependants first. Each version
includes all active targets. Validation checks dependencies, target
conflicts and signatures without executing migration callbacks.

Each VLIB thread adopts its own node bindings and function table at a loop
boundary. Old and new implementations can execute concurrently. For work
that can outlive one loop, call ``vlib_patch_acquire(0)`` when scheduling,
or ``vlib_patch_acquire(1)`` on an external thread. Use
``vlib_patch_invoke`` for each non-suspending callback and call
``vlib_patch_release_token`` once after completion or cancellation.
Keep suspended state outside the callback. Unregistered external threads
use the built-in function implementations. The compiler excludes known
suspension paths. Review indirect calls and cross-module suspension manually.

Stateful patches implement the following callback contract.

* ``prepare`` allocates side state. ``migrate`` performs one bounded batch,
  returning positive for more work, zero for success or negative for failure.
  The migration deadline is 60 seconds. Callbacks execute on the main thread
  and must return promptly.
* ``activate`` publishes compatible access before code publication.
  ``revert`` must handle partial preparation and restore compatible access
  before a requested rollback. Both return zero on success. Make activation
  repeatable in case a rollback times out.
* Keep changes made to sessions and configuration during the transition
  visible to both generations using shared accessors, dual writes or a
  change log. The patch author owns synchronization and reconciliation.
  ``retire`` releases migration resources after a successful rollback and
  reader drain, or after an aborted migration is undone.

A five-second switch timeout republishes the previous version. Check the
job detail for missing threads and outstanding callbacks. After a further
five seconds a stalled rollback reports failure. Maintenance retains the
old and new versions and defers subsequent jobs until readers and workers
finish. A permanently stalled
worker or leaked token can block subsequent maintenance. A failed state
rollback requires intervention by the patch owner.

Recover an interface
--------------------

Check capabilities and direct dependencies before selecting a scope.
Replace IFACE with the name of an existing interface::

  show interface recovery capabilities
  show interface recovery IFACE details
  reinit interface IFACE
  reinit interface IFACE driver
  reinit interface IFACE protocol lacp
  reinit interface IFACE full
  show interface recovery history

The default scope is full. It refreshes applicable driver and protocol
state plus standard output runtime and forwarding lookup data. A child
interface refresh does not reset the parent device. A physical port reset
can interrupt its subinterfaces and affect its bond. Existing configuration
and interface indices stay attached. Matching pending requests share a job.
A failed reset can leave the target isolated. Correct the cause and repeat
the same scope or run full recovery. Completion verifies local state.
Peer negotiation and link readiness can take longer.

* DPDK reconfigures the port and queues, restores configured filters, flows,
  receive distribution and interrupt descriptors. A driver reset event
  requests hardware reset. The reset check rejects ports sharing the same
  DPDK device. Verify hardware reset domains beyond that device with the NIC
  vendor. Native drivers restart the primary port using existing queues.
  Native secondary hardware interfaces share the queues and block a primary
  restart, removal or detach. A timed-out native restart keeps the port
  reserved until the driver callback returns. A worker acknowledgement
  timeout reports failure after five seconds and defers cleanup until the
  last worker finishes.
* L3 point-to-point GRE, point-to-point IPIP and unicast VXLAN,
  Geneve, VXLAN-GPE and GTP-U can
  refresh the graph slot for an existing forwarding parent. A missing
  graph edge, changed parent or unsupported multipath selection fails
  before rewriting the slot.
* Bond refreshes active membership. Request LACP recovery on a member to
  restart its state machines. Recover members individually and check
  synchronization before proceeding to the next member. Link-state changes
  can invoke existing VPP worker synchronization.
* TAP rebinds existing vhost backends and notifications. Virtio restores
  notifications on devices still reporting driver readiness. Memif and
  vhost-user restore notifications or clear eligible incomplete connections.
  Reconnection can require the peer and normal graph synchronization.
* AF_PACKET, AF_XDP, Netmap, RDMA, VMXNET3, IDPF and legacy tuntap have
  device-specific queue, filter or notification repairs. These operations
  do not replace a failed device. Software interfaces use the applicable
  runtime refresh. An unavailable driver or protocol scope returns an error.

Automatic recovery is disabled per interface. Configure seconds as follows::

  set interface recovery IFACE retries 3
  set interface recovery IFACE delays 1 5 15
  set interface recovery IFACE cooldown 60
  set interface recovery IFACE enable
  show interface recovery
  set interface recovery IFACE disable

The policy allows zero to three retries after the initial attempt. A zero
delay selects the corresponding default. Success starts cooldown. Exhaustion
stops automatic attempts until successful manual recovery. Reducing the
retry limit below the failure count during backoff stops retries immediately.
Monitoring
requires a registered fault detector. A link going down, idle traffic or
an absent peer alone does not request recovery. The last active bond member
is protected from automatic recovery. Disabling monitoring leaves an
already isolated operation running to completion.

Interface details retain the completed attempt count and most recent
recovery result beyond the global history window. Manual attempts and
automatic retries count individually. Merged requests and cancelled
automatic checks do not add attempts. Deleting the interface or recycling
a hidden GTP-U, VXLAN-GPE or PPPoE interface invalidates pending work and
clears its policy, counter and result.

Observe jobs and verify forwarding
----------------------------------

The binary API defines ``livepatch_request(action, target)``, ``livepatch_dump()``,
``interface_recovery_request(sw_if_index, scope, protocol)``,
``interface_recovery_set(sw_if_index, enable, retries, cooldown, delays)``
and ``interface_recovery_get(sw_if_index)``. Use ``maintenance_get(job_id)``
for queued (0), running (1), done (2) or failed (3) jobs. Subscribe using
``want_maintenance_events(enable)`` for best-effort ``maintenance_event``
notifications. Poll after missed events. VPP retains the latest 256 jobs
and logs completion. Statistics expose ``/maintenance/completed`` and
``/maintenance/failed``. The barriers field counts all global worker
synchronizations during the job, including concurrent unrelated activity.

The livepatch verification job builds an instrumented debug tree, runs
the tool and runtime suites and records an inventory. It checks that every
selected test passes with the main thread alone and repeats the runtime
suites with two workers. The standalone vppinfra job checks pointer pool
iteration after deleting the last interface slot and reusing it in debug,
release and AddressSanitizer builds. For production
qualification replay identical numbered traffic on the same CPU placement,
NIC queues, offloads and packet sizes with a baseline release build, an
instrumented build and active patches. Record received packets per second,
latency percentiles, maximum gap, missing, duplicate and reordered sequence
numbers, worker barriers and resident memory. Measure target interruption
and independent traffic separately. Exercise real DPDK initialization
failures, shared resets, link negotiation, state migration under concurrent
writes and rollback with live sessions before deployment.
