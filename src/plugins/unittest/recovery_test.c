/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/vnet.h>
#include <vnet/interface/recovery.h>
#if VPP_ENABLE_LIVEPATCH
#include <vlib/livepatch/patch.h>

static __clib_noinline int
maintenance_probe (int input)
{
  return input + 1;
}

static clib_error_t *
probe_command (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  static vlib_patch_token_t *pin;
  int value;
  if (unformat (input, "%d", &value))
    vlib_cli_output (vm, "%d", maintenance_probe (value));
  else if (!pin && unformat (input, "pin"))
    pin = vlib_patch_acquire (0);
  else if (pin && unformat (input, "release"))
    {
      vlib_patch_release_token (pin);
      pin = 0;
    }
  else
    return clib_error_return (0, "expected a value, pin or release");
  return 0;
}

VLIB_CLI_COMMAND (probe_cli, static) = {
  .path = "test livepatch",
  .short_help = "test livepatch <value>|pin|release",
  .function = probe_command,
  .is_mp_safe = 1,
};
#endif

typedef struct
{
  u32 failures, attempts;
  int fault, isolated, configured;
} test_recovery_t;

static test_recovery_t *states;

static int
test_applies (const vnet_recovery_target_t *target)
{
  return target->sw_if_index < vec_len (states) && states[target->sw_if_index].configured;
}

static int
test_fault (const vnet_recovery_target_t *target)
{
  return states[target->sw_if_index].fault;
}

static void
test_isolate (const vnet_recovery_target_t *target, int enable)
{
  states[target->sw_if_index].isolated = enable;
}

static clib_error_t *
test_reset (const vnet_recovery_target_t *target)
{
  test_recovery_t *state = &states[target->sw_if_index];
  state->attempts++;
  if (state->failures)
    {
      state->failures--;
      return clib_error_return (0, "injected recovery failure");
    }
  state->fault = 0;
  return 0;
}

static const vnet_recovery_ops_t test_ops = {
  .name = "test",
  .applies = test_applies,
  .fault = test_fault,
  .isolate = test_isolate,
  .reset = test_reset,
};

static clib_error_t *
test_recovery_init (vlib_main_t *vm)
{
  vnet_recovery_register_protocol (&test_ops);
  return 0;
}

VLIB_INIT_FUNCTION (test_recovery_init);

static clib_error_t *
test_recovery_deleted (vnet_main_t *vnm, u32 index, u32 add)
{
  if (!add && index < vec_len (states))
    states[index] = (test_recovery_t) { 0 };
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (test_recovery_deleted);

static clib_error_t *
test_recovery_command (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 index, failures;
  if (unformat (input, "fault %U %u", unformat_vnet_sw_interface, vnm, &index, &failures))
    {
      vec_validate (states, index);
      states[index] =
	(test_recovery_t) { .configured = 1, .fault = failures != 0, .failures = failures };
      return 0;
    }
  if (unformat (input, "status %U", unformat_vnet_sw_interface, vnm, &index))
    {
      test_recovery_t state = { 0 };
      if (index < vec_len (states))
	state = states[index];
      vlib_cli_output (vm, "attempts %u isolated %d", state.attempts, state.isolated);
      return 0;
    }
  return clib_error_return (0, "expected fault <interface> <count> or status <interface>");
}

VLIB_CLI_COMMAND (test_recovery_cli, static) = {
  .path = "test recovery",
  .short_help = "test recovery fault <interface> <count> | status <interface>",
  .function = test_recovery_command,
  .is_mp_safe = 1,
};
