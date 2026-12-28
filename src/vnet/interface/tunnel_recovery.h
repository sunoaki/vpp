/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_vnet_interface_tunnel_recovery_h
#define included_vnet_interface_tunnel_recovery_h

#include <vnet/interface/recovery.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/dpo/load_balance.h>

typedef struct
{
  const ip46_address_t *destination;
  fib_node_index_t entry;
  u32 fib_index, encap_node;
  dpo_id_t *next;
  u8 skip_single_bucket;
} vnet_tunnel_forwarding_t;

static inline dpo_id_t
vnet_tunnel_parent (const vnet_tunnel_forwarding_t *tunnel)
{
  dpo_id_t parent = DPO_INVALID;
  fib_forward_chain_type_t chain = ip46_address_is_ip4 (tunnel->destination) ?
				     FIB_FORW_CHAIN_TYPE_UNICAST_IP4 :
				     FIB_FORW_CHAIN_TYPE_UNICAST_IP6;
  fib_entry_contribute_forwarding (tunnel->entry, chain, &parent);

  /* Geneve needs the flow hash for its UDP source port but can bypass
     load balancing when there is only one possible choice. */
  while (tunnel->skip_single_bucket && parent.dpoi_type == DPO_LOAD_BALANCE)
    {
      load_balance_t *balance = load_balance_get (parent.dpoi_index);
      if (balance->lb_n_buckets != 1)
	break;
      dpo_copy (&parent, load_balance_get_bucket_i (balance, 0));
    }
  return parent;
}

static inline void
vnet_tunnel_restack (const vnet_tunnel_forwarding_t *tunnel)
{
  dpo_id_t parent = vnet_tunnel_parent (tunnel);
  dpo_stack_from_node (tunnel->encap_node, tunnel->next, &parent);
  dpo_reset (&parent);
}

static inline clib_error_t *
vnet_tunnel_recover (const vnet_tunnel_forwarding_t *tunnel, int apply)
{
  fib_prefix_t destination;
  fib_prefix_from_ip46_addr (fib_ip_proto (!ip46_address_is_ip4 (tunnel->destination)),
			     tunnel->destination, &destination);
  if (tunnel->entry == FIB_NODE_INDEX_INVALID ||
      tunnel->entry != fib_table_lookup_exact_match (tunnel->fib_index, &destination))
    return clib_error_return (0, "tunnel destination tracking changed");
  dpo_id_t parent = vnet_tunnel_parent (tunnel);
  clib_error_t *error = dpo_recover_from_node (tunnel->encap_node, tunnel->next, &parent, apply);
  dpo_reset (&parent);
  return error;
}

#endif
