/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_lacp_recovery_h
#define included_lacp_recovery_h

int lacp_member_isolated (const member_if_t *member);
void lacp_record_progress (vlib_main_t *vm, member_if_t *member, lacp_error_t result);

#endif
