/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#ifndef __included_ip6_ioam_e2e_h__
#define __included_ip6_ioam_e2e_h__

#include <ioam/lib-e2e/e2e_util.h>
#include "ip6_ioam_seqno.h"

typedef CLIB_PACKED(struct {
  ip6_hop_by_hop_option_t hdr;
  ioam_e2e_packet_t e2e_hdr;
}) ioam_e2e_option_t;

#define foreach_ioam_e2e_stats _ (TRUNCATED, "Pkts with an E2E option shorter than the E2E header")

typedef enum
{
#define _(sym, str) IOAM_E2E_##sym,
  foreach_ioam_e2e_stats
#undef _
    IOAM_E2E_N_STATS,
} ioam_e2e_stats_t;

typedef struct ioam_e2e_data_t_ {
  u32 flow_ctx;
  u32 pad;
  ioam_seqno_data seqno_data;
} ioam_e2e_data_t;

typedef struct {
  u64 counters[IOAM_E2E_N_STATS];
  ioam_e2e_data_t *e2e_data;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} ioam_e2e_main_t;

extern ioam_e2e_main_t ioam_e2e_main;

static_always_inline void
ioam_e2e_stats_increment_counter (ioam_e2e_stats_t counter, u64 increment)
{
  ioam_e2e_main.counters[counter] += increment;
}

static inline ioam_seqno_data *
ioam_e2ec_get_seqno_data_from_flow_ctx (u32 flow_ctx)
{
  ioam_e2e_data_t *data = NULL;
  u32 index;

  index =  get_flow_data_from_flow_ctx(flow_ctx,
                                       HBH_OPTION_TYPE_IOAM_EDGE_TO_EDGE);
  data = &ioam_e2e_main.e2e_data[index];
  return &(data->seqno_data);
}

static inline u32
ioam_e2e_get_cur_seqno_from_flow_ctx (u32 flow_ctx)
{
  ioam_seqno_data *data = NULL;

  data =  ioam_e2ec_get_seqno_data_from_flow_ctx(flow_ctx);
  return data->seq_num;
}

#endif /* __included_ioam_e2e_h__ */
