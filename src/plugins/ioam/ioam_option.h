/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#ifndef __included_ioam_option_h__
#define __included_ioam_option_h__

#include <vlib/vlib.h>
#include <vppinfra/types.h>
#include <vppinfra/clib.h>
#include <vnet/ip/ip6_hop_by_hop_packet.h>
#include <ioam/lib-trace/trace_util.h>

/*
 * An option's declared length is what the packet says the option's data
 * occupies. The scans that dispatch handlers bound that declared length at
 * most, and only against the hop-by-hop header, so an option may declare
 * fewer bytes than the fixed-size structure a handler casts it to. A handler
 * that dereferences such a structure, for a read or for a store, therefore
 * has to check that the declared data covers it.
 *
 * opt is the {u8 type, u8 length} header that starts every iOAM option;
 * opt_data_len is the length field the packet declared for the data that
 * follows it. Returns non-zero when the declared data area ends no later
 * than buffer_end and [offset, offset + length) lies inside it.
 */
static_always_inline int
ioam_option_fits (const void *opt, u8 opt_data_len, const u8 *buffer_end, u32 offset, u32 length)
{
  const u8 *data = (const u8 *) opt + 2;
  const u8 *data_end = data + opt_data_len;

  if (PREDICT_FALSE (data_end > buffer_end))
    return 0;

  return offset <= opt_data_len && length <= opt_data_len - offset;
}

/*
 * Non-zero when the option declares room for a fixed-size packed option
 * structure and the data it declares ends inside the buffer. Every handler
 * that casts an option to such a structure asks this before touching it,
 * because the declared length is the packet's claim, not a guarantee that
 * the structure fits.
 */
static_always_inline int
ioam_option_holds_struct (const void *opt, u8 opt_data_len, const u8 *buffer_end, u32 struct_size)
{
  return ioam_option_fits (opt, opt_data_len, buffer_end, 0,
			   struct_size - sizeof (ip6_hop_by_hop_option_t));
}

/* Number of u32 words the trace write path stores for a trace type. */
static_always_inline u32
ioam_trace_elt_words (u8 trace_type)
{
  u32 words = 0;

  if (trace_type & BIT_TTL_NODEID)
    words++;
  if (trace_type & BIT_ING_INTERFACE)
    words++;
  if (trace_type & BIT_TIMESTAMP)
    words++;
  if (trace_type & BIT_APPDATA)
    words++;

  return words;
}

/*
 * Bytes of trace element data an option carries. The declared length covers
 * the trace type and remaining element count as well, so the first two bytes
 * are not part of it, and a declared length below that leaves nothing.
 * Returns 0 rather than wrapping when the length is too small, and when the
 * option does not fit in the buffer that holds it. Pass a NULL buffer_end
 * when the caller has no packet end to compare against.
 */
static_always_inline u32
ioam_trace_data_len (const void *opt, u8 opt_data_len, const u8 *buffer_end)
{
  if (PREDICT_FALSE (opt_data_len < sizeof (ioam_trace_hdr_t)))
    return 0;

  if (buffer_end &&
      PREDICT_FALSE ((const u8 *) opt + sizeof (ip6_hop_by_hop_option_t) + opt_data_len >
		     buffer_end))
    return 0;

  return opt_data_len - sizeof (ioam_trace_hdr_t);
}

#endif /* __included_ioam_option_h__ */
