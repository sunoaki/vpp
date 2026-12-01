/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2018 Cisco and/or its affiliates.
 */

#include <igmp/igmp.h>
#include <vnet/ip/ip.h>

u8 *
format_igmp_type (u8 * s, va_list * args)
{
  igmp_type_t type = va_arg (*args, int);

  switch (type)
    {
#define _(n,f) case IGMP_TYPE_##f: return (format (s, "%s", #f));
      foreach_igmp_type
#undef _
    }
  return format (s, "unknown:%d", type);
}

u8 *
format_igmp_membership_group_type (u8 * s, va_list * args)
{
  igmp_membership_group_v3_type_t type = va_arg (*args, int);

  switch (type)
    {
#define _(n,f)  case IGMP_MEMBERSHIP_GROUP_##f: return (format (s, "%s", #f));
      foreach_igmp_membership_group_v3_type
#undef _
    }
  return (format (s, "unknown:%d", type));
}

u8 *
format_igmp_filter_mode (u8 * s, va_list * args)
{
  igmp_filter_mode_t mode = va_arg (*args, igmp_filter_mode_t);

  switch (mode)
    {
#define _(n,f)  case IGMP_FILTER_MODE_##f: return (format (s, "%s", #f));
      foreach_igmp_filter_mode
#undef _
    }
  return (format (s, "unknown:%d", mode));

}

u8 *
format_igmp_mode (u8 * s, va_list * args)
{
  igmp_mode_t mode = va_arg (*args, igmp_mode_t);

  switch (mode)
    {
#define _(n,f)  case IGMP_MODE_##f: return (format (s, "%s", #f));
      foreach_igmp_mode
#undef _
    }
  return (format (s, "unknown:%d", mode));

}

u8 *
format_igmp_header (u8 * s, va_list * args)
{
  igmp_header_t *hdr = va_arg (*args, igmp_header_t *);
  u32 max_header_bytes = va_arg (*args, u32);
  u32 indent;

  if (max_header_bytes < sizeof (hdr[0]))
    return format (s, "IGMP header truncated");

  indent = format_get_indent (s);
  indent += 2;

  s =
    format (s, "%U%U: code %u, checksum 0x%04x", format_white_space, indent,
	    format_igmp_type, hdr->type, hdr->code,
	    clib_net_to_host_u16 (hdr->checksum));
  return s;
}

u8 *
format_igmp_report_v3 (u8 * s, va_list * args)
{
  igmp_membership_report_v3_t *igmp =
    va_arg (*args, igmp_membership_report_v3_t *);
  u32 max_header_bytes = va_arg (*args, u32);
  igmp_membership_group_v3_t *group;

  u32 len = sizeof (igmp_membership_report_v3_t);
  u32 n_groups;
  u32 indent;
  u32 i, j;
  u8 truncated = 0;

  if (max_header_bytes < len)
    return format (s, "IGMP report truncated");

  indent = format_get_indent (s);
  indent += 2;

  n_groups = clib_net_to_host_u16 (igmp->n_groups);

  s = format (s, "%Un_groups %u", format_white_space, indent, n_groups);
  indent += 2;

  for (i = 0; i < n_groups; i++)
    {
      u32 n_src_addresses;
      u32 group_len;

      /*
       * the group count comes from the packet, and each record's own source
       * count gives the offset of the next one, so only walk a record that
       * the bytes handed to this formatter actually hold
       */
      if (max_header_bytes - len < sizeof (igmp_membership_group_v3_t))
	{
	  truncated = 1;
	  break;
	}

      group = group_ptr (igmp, len);
      n_src_addresses = clib_net_to_host_u16 (group->n_src_addresses);
      group_len = sizeof (igmp_membership_group_v3_t) + sizeof (ip4_address_t) * n_src_addresses;

      if (max_header_bytes - len < group_len)
	{
	  truncated = 1;
	  break;
	}

      s = format (s, "\n%U%U: %U, sources %u", format_white_space, indent,
		  format_igmp_membership_group_type, group->type, format_ip4_address,
		  &group->group_address, n_src_addresses);
      indent += 2;
      for (j = 0; j < n_src_addresses; j++)
	{
	  s =
	    format (s, "\n%U%U", format_white_space, indent,
		    format_ip4_address, &group->src_addresses[j]);
	}
      indent -= 2;
      len += group_len;
    }

  if (truncated)
    s = format (s, "\n%Uigmp report truncated after %u of %u groups", format_white_space, indent, i,
		n_groups);

  return s;
}

u8 *
format_igmp_query_v3 (u8 * s, va_list * args)
{
  igmp_membership_query_v3_t *igmp = va_arg (*args, igmp_membership_query_v3_t *);
  u32 max_header_bytes = va_arg (*args, u32);
  u32 n_src_addresses;
  u32 indent;
  u32 i;
  u8 truncated = 0;

  if (max_header_bytes < sizeof (igmp[0]))
    return format (s, "IGMP query truncated");

  indent = format_get_indent (s);
  indent += 2;

  ip4_address_t tmp;
  tmp.as_u32 = 0;

  n_src_addresses = clib_net_to_host_u16 (igmp->n_src_addresses);

  if ((!ip4_address_compare (&igmp->group_address, &tmp)) && (n_src_addresses == 0))
    s = format (s, "%UGeneral Query", format_white_space, indent);
  else if (n_src_addresses == 0)
    s = format (s, "%UGroup-Specific Query: %U", format_white_space, indent, format_ip4_address,
		&igmp->group_address);
  else
    {
      u32 len = sizeof (igmp[0]);

      s = format (s, "%UGroup-and-Source-Specific Query: %U", format_white_space, indent,
		  format_ip4_address, &igmp->group_address);
      indent += 2;

      /*
       * the source count comes from the packet, so only walk as many addresses
       * as the bytes handed to this formatter actually hold
       */
      for (i = 0; i < n_src_addresses; i++)
	{
	  if (max_header_bytes - len < sizeof (ip4_address_t))
	    {
	      truncated = 1;
	      break;
	    }

	  s = format (s, "\n%U%U", format_white_space, indent, format_ip4_address,
		      &igmp->src_addresses[i]);
	  len += sizeof (ip4_address_t);
	}

      if (truncated)
	s = format (s, "\n%Uigmp query truncated after %u of %u source addresses",
		    format_white_space, indent, i, n_src_addresses);
    }
  return s;
}

u8 *
format_igmp_src_addr_list (u8 * s, va_list * args)
{
  ip46_address_t *ss, *srcs;

  srcs = va_arg (*args, ip46_address_t *);

  s = format (s, "[");
  vec_foreach (ss, srcs)
  {
    s = format (s, "%U ", format_ip46_address, ss, IP46_TYPE_ANY);
  }
  s = format (s, "]");

  return (s);
}

u8 *
format_igmp_key (u8 * s, va_list * args)
{
  const igmp_key_t *key = va_arg (*args, const igmp_key_t *);

  s = format (s, "%U", format_ip46_address, key, IP46_TYPE_ANY);

  return (s);
}

u8 *
format_igmp_proxy_device_id (u8 * s, va_list * args)
{
  u32 id = va_arg (*args, u32);

  s = (id == ~0) ? s : format (s, "proxy device: %u", id);

  return (s);
}
