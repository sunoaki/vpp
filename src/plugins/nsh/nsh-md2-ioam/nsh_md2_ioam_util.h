/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Cisco and/or its affiliates.
 */

#ifndef __included_nsh_md2_ioam_util_h__
#define __included_nsh_md2_ioam_util_h__

#include <lisp/lisp-gpe/lisp_gpe_packet.h>
#include <vnet/ip/ip.h>
#include <nsh/nsh.h>
#include <nsh/nsh-md2-ioam/nsh_md2_ioam.h>
#include <nsh/nsh_packet.h>


extern nsh_option_map_t *nsh_md2_lookup_option (u16 class, u8 type);


typedef struct
{
  u8 trace_data[256];
} nsh_transit_trace_t;

STATIC_ASSERT ((uword) (NSH_LEN_MASK * 4) <= sizeof (((nsh_transit_trace_t *) 0)->trace_data),
	       "masked NSH length must fit the trace buffer");

always_inline void
nsh_md2_ioam_encap_decap_ioam_v4_one_inline (vlib_main_t * vm,
					     vlib_node_runtime_t * node,
					     vlib_buffer_t * b0,
					     u32 * next0, u32 drop_node_val,
					     u8 use_adj)
{
  ip4_header_t *ip0;
  udp_header_t *udp_hdr0;
  lisp_gpe_header_t *lisp_gpe_hdr0;
  nsh_base_header_t *nsh_hdr;
  nsh_tlv_header_t *opt0;
  nsh_tlv_header_t *limit0;
  nsh_main_t *hm = &nsh_main;
  nsh_option_map_t *nsh_option;
  u32 nsh_len;
  uword bytes_left;
  uword nsh_offset;

  /* Populate the iOAM header */
  ip0 = vlib_buffer_get_current (b0);
  udp_hdr0 = (udp_header_t *) (ip0 + 1);
  lisp_gpe_hdr0 = (lisp_gpe_header_t *) (udp_hdr0 + 1);
  nsh_hdr = (nsh_base_header_t *) (lisp_gpe_hdr0 + 1);
  opt0 = (nsh_tlv_header_t *) (nsh_hdr + 1);

  /*
   * Basic validity checks
   *
   * The length field is only usable once its two TTL bits are masked off,
   * and the whole NSH header has to be present in the packet before any of
   * its fields is read: the header sits behind the IP, UDP and LISP-GPE
   * headers, not at the start of the buffer.
   */
  bytes_left = b0->current_length;
  nsh_offset = (u8 *) nsh_hdr - (u8 *) ip0;
  if (PREDICT_FALSE (bytes_left < nsh_offset + sizeof (nsh_base_header_t)))
    {
      *next0 = drop_node_val;
      return;
    }
  bytes_left -= nsh_offset;

  nsh_len = (nsh_hdr->length & NSH_LEN_MASK) * 4;
  if (PREDICT_FALSE (nsh_len < sizeof (nsh_base_header_t) || nsh_len > bytes_left ||
		     nsh_len > clib_net_to_host_u16 (ip0->length)))
    {
      *next0 = drop_node_val;
      return;
    }

  if (nsh_hdr->md_type != 2)
    {
      *next0 = drop_node_val;
      return;
    }

  limit0 = (nsh_tlv_header_t *) ((u8 *) nsh_hdr + nsh_len);

  /* Scan the set of h-b-h options, process ones that we understand */
  while (opt0 < limit0)
    {
      u8 type0;
      uword remaining;

      type0 = opt0->type;
      if (type0 == 0) /* Pad1 */
	{
	  opt0 = (nsh_tlv_header_t *) ((u8 *) opt0) + 1;
	  continue;
	}

      remaining = (uword) ((u8 *) limit0 - (u8 *) opt0);
      if (PREDICT_FALSE (remaining < sizeof (nsh_tlv_header_t) ||
			 (uword) opt0->length + sizeof (nsh_tlv_header_t) > remaining))
	{
	  *next0 = drop_node_val;
	  return;
	}

      if (type0 != 1) /* PadN carries no option body */
	{
	  nsh_option = nsh_md2_lookup_option (opt0->class, opt0->type);
	  if ((nsh_option != NULL) && (hm->options[nsh_option->option_id]))
	    {
	      if ((*hm->options[nsh_option->option_id]) (b0, opt0) < 0)
		{
		  *next0 = drop_node_val;
		  return;
		}
	    }
	}
      opt0 =
	(nsh_tlv_header_t *) (((u8 *) opt0) + opt0->length +
			      sizeof (nsh_tlv_header_t));
    }


  if (PREDICT_FALSE (b0->flags & VLIB_BUFFER_IS_TRACED))
    {
      nsh_transit_trace_t *tr = vlib_add_trace (vm, node, b0, sizeof (*tr));
      clib_memcpy_fast (&(tr->trace_data), nsh_hdr, nsh_len);
    }
  return;
}

#endif
