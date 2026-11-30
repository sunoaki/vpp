#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, GRE
from scapy.packet import Raw

from config import config
from framework import VppTestCase
from asfframework import VppTestRunner
from vpp_gre_interface import VppGreInterface
from vpp_ip_route import (
    VppIpInterfaceAddress,
    VppIpRoute,
    VppIpTable,
    VppRoutePath,
    find_route,
)
from vpp_papi import VppEnum
from vpp_teib import VppTeib


@unittest.skipIf("gre" in config.excluded_plugins, "Exclude GRE plugin tests")
class TestGreTeib(VppTestCase):
    """GRE configuration identity and TEIB ingress ownership"""

    # src/vnet/error.h: VNET_API_ERROR_ENTRY_ALREADY_EXISTS
    VNET_API_ERROR_ENTRY_ALREADY_EXISTS = -116

    def setUp(self):
        super().setUp()
        self.create_pg_interfaces(range(2))
        for interface in self.pg_interfaces:
            interface.admin_up()
            interface.config_ip4()
            interface.resolve_arp()
            interface.config_ip6()
            interface.resolve_ndp()

    def tearDown(self):
        for interface in self.pg_interfaces:
            interface.unconfig()
            interface.admin_down()
        super().tearDown()

    def make_tunnel(self, is_ip6, key, multipoint=False, table=0):
        modes = VppEnum.vl_api_tunnel_mode_t
        source = self.pg0.local_ip6 if is_ip6 else self.pg0.local_ip4
        destination = self.pg0.remote_ip6 if is_ip6 else self.pg0.remote_ip4
        if multipoint:
            destination = "::" if is_ip6 else "0.0.0.0"
        tunnel = VppGreInterface(
            self,
            source,
            destination,
            outer_table_id=table,
            mode=modes.TUNNEL_API_MODE_MP if multipoint else modes.TUNNEL_API_MODE_P2P,
            gre_key=key,
        ).add_vpp_config()
        tunnel.admin_up()
        tunnel.config_ip4()
        self.assert_tunnels(tunnel)
        return tunnel

    def assert_tunnels(self, *tunnels):
        for tunnel in tunnels:
            details = self.vapi.gre_tunnel_v2_dump(sw_if_index=tunnel.sw_if_index)
            self.assertEqual(len(details), 1)
            actual = details[0].tunnel
            self.assertEqual(actual.sw_if_index, tunnel.sw_if_index)
            self.assertEqual(str(actual.src), tunnel.t_src)
            expected_dst = tunnel.t_dst
            if (
                tunnel.t_mode == VppEnum.vl_api_tunnel_mode_t.TUNNEL_API_MODE_MP
                and expected_dst == "::"
            ):
                expected_dst = "0.0.0.0"
            self.assertEqual(str(actual.dst), expected_dst)
            self.assertEqual(actual.mode, tunnel.t_mode)
            self.assertEqual(actual.type, tunnel.t_type)
            self.assertEqual(actual.key, tunnel.t_gre_key)
            self.assertEqual(actual.outer_table_id, tunnel.t_outer_table)
            self.assertEqual(actual.session_id, tunnel.t_session)
            interfaces = self.vapi.sw_interface_dump(sw_if_index=tunnel.sw_if_index)
            self.assertEqual([i.sw_if_index for i in interfaces], [tunnel.sw_if_index])

    def delete_tunnel(self, tunnel):
        tunnel.unconfig()
        response = self.vapi.gre_tunnel_add_del_v2(
            is_add=0,
            tunnel={
                "src": tunnel.t_src,
                "dst": tunnel.t_dst,
                "outer_table_id": tunnel.t_outer_table,
                "instance": 0xFFFFFFFF,
                "type": tunnel.t_type,
                "mode": tunnel.t_mode,
                "flags": tunnel.t_flags,
                "session_id": tunnel.t_session,
                "key": tunnel.t_gre_key,
            },
        )
        self.assertEqual(response.sw_if_index, tunnel.sw_if_index)
        self.assertEqual(
            list(self.vapi.gre_tunnel_v2_dump(sw_if_index=tunnel.sw_if_index)), []
        )
        self.assertEqual(
            list(self.vapi.sw_interface_dump(sw_if_index=tunnel.sw_if_index)), []
        )

    def make_peer(self, tunnel, is_ip6, peer):
        next_hop = self.pg0.remote_ip6 if is_ip6 else self.pg0.remote_ip4
        entry = VppTeib(self, tunnel, peer, next_hop).add_vpp_config()
        self.assertTrue(entry.query_vpp_config())
        return entry

    def bind_to_table(self, interface, is_ip6, table_id):
        """bind the interface's family to a table, failing here if VPP declines

        ip_table_bind answers ADDRESS_FOUND_FOR_INTERFACE for every bind, the
        one back to table 0 included, while the interface still holds a global
        address of the family. So an address the family has comes off before
        the bind and goes back on after it, and the interface keeps it in
        whichever table it was moved to. The flags are left alone, so teardown
        still removes the address. The returned value is asserted, so a refusal
        fails here, and a zero also proves the destination table existed:
        ip_table_bind answers NO_SUCH_FIB for a table that does not.
        """
        address = self.vapi.sw_interface_add_del_address
        prefix = interface.local_ip6_prefix if is_ip6 else interface.local_ip4_prefix
        configured = interface.has_ip6_config if is_ip6 else interface.has_ip4_config
        if configured:
            address(sw_if_index=interface.sw_if_index, prefix=prefix, is_add=0)
        try:
            bind = self.vapi.sw_interface_set_table(
                interface.sw_if_index, 1 if is_ip6 else 0, table_id
            )
            self.assertEqual(bind.retval, 0)
        finally:
            if configured:
                address(sw_if_index=interface.sw_if_index, prefix=prefix)

    def add_peer_raw(self, tunnel, is_ip6, peer):
        """add and register a peer the way make_peer does, without checking"""
        next_hop = self.pg0.remote_ip6 if is_ip6 else self.pg0.remote_ip4
        return VppTeib(self, tunnel, peer, next_hop).add_vpp_config()

    def remove_peer(self, entry):
        """delete a registered peer, assert it is gone, and unregister it

        VppTeib.remove_vpp_config only calls the API; it does not unregister.
        The registry keeps one entry per object_id and ignores a later object
        with the same id, and unregister is keyed on that id, so this removes
        the registration whichever instance made it: in
        test_gre_teib_unbound_peer the registry held the object make_peer
        created, and the one add_peer_raw created beside it was ignored as a
        duplicate. A registration left behind is queried again at teardown,
        and a peer whose tunnel has since been deleted names a sw_if_index the
        API no longer accepts: teib_entry_del is keyed by that index, and
        teib_api.c validates it before the delete.
        """
        entry.remove_vpp_config()
        self.assertFalse(entry.query_vpp_config())
        self.registry.unregister(entry.object_id(), self.logger)

    def peer_has_adj_fib(self, is_ip6, table_id, peer, tunnel):
        """whether peer has an adj fib on the tunnel in that table

        teib_adj_fib_add installs the adj fib on the TEIB entry's interface,
        which is the tunnel, so the tunnel is what the path has to name.
        """
        return find_route(
            self,
            peer,
            128 if is_ip6 else 32,
            table_id,
            sw_if_index=tunnel.sw_if_index,
        )

    def teib_peers_on(self, sw_if_index):
        """the peers the TEIB dump lists against an sw_if_index"""
        return [
            str(entry.entry.peer)
            for entry in self.vapi.teib_dump()
            if entry.entry.sw_if_index == sw_if_index
        ]

    def test_gre_teib_unbound_peer(self):
        """a peer's adj fib is removed from the table the entry put it in

        A TEIB entry's adj fib is installed on the tunnel the entry is keyed on,
        in the table that tunnel is bound to, so the tunnel is what the
        subtests bind and what the adj fib has to name.

        The peer is deleted while the tunnel is still bound to table 1, so the
        delete path is what takes the adj fib out of table 1: no binding move
        has run, so teib_walk_table_bind has not re-homed it first. The unbind
        comes after the delete, and then has to carry the re-added adj fib out
        of table 1 through that walk.

        What this does not pin: with the tunnel still bound to table 1, the
        table recorded with the entry and the binding resolved at delete time
        are the same table, so a remove that resolved the binding again would
        also name table 1 and pass here. A live adj fib cannot be made to
        separate them through the public API either: moving the binding first
        re-homes the adj fib in teib_walk_table_bind, which leaves the delete
        with the two tables equal again. The FIB_SOURCE_ADJ lock count would
        separate them, and no route dump exposes it. So this case pins that the
        adj fib follows the entry's own table through a delete and a binding
        move; it does not pin which of the two tables the remove consulted.

        Every subTest stands on its own: table 1 is created empty for it, and
        the tunnel named here is the one that moves, since the adj fib follows
        it. In the v4 subTest the tunnel's IPv4 address comes off for the bind,
        because VPP refuses to move an interface that still has a global
        address of the family; the tunnel is configured for v4 only, so the v6
        subTest has no address of the family to take off. The bind to table 1
        is asserted, so a refusal fails here instead of leaving the peer in
        table 0.

        Each peer this case adds is removed by handle, and the second one is
        removed before the tunnel goes. Since teib.c's interface add/del
        callback now deletes an entry with its interface, the tunnel delete
        would also take the entry, and the assertions below would no longer
        run on teib_entry_del's own path. Removing the peer first keeps this
        case pinning that path, which is what it is for.
        """
        for is_ip6 in (False, True):
            with self.subTest(is_ip6=is_ip6):
                table = VppIpTable(self, 1, is_ip6=is_ip6).add_vpp_config()
                try:
                    tunnel = self.make_tunnel(is_ip6, 0x12345678, multipoint=True)
                    self.bind_to_table(tunnel, is_ip6, 1)
                    self.assert_tunnels(tunnel)
                    peer = "198.19.0.4" if not is_ip6 else "2001:db8::4"
                    entry = self.make_peer(tunnel, is_ip6, peer)
                    self.assertTrue(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))
                    with self.vapi.assert_known_api_retval(
                        retvals=[self.VNET_API_ERROR_ENTRY_ALREADY_EXISTS]
                    ):
                        self.add_peer_raw(tunnel, is_ip6, peer)
                    self.remove_peer(entry)
                    self.assertFalse(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))
                    entry = self.add_peer_raw(tunnel, is_ip6, peer)
                    self.assertTrue(entry.query_vpp_config())
                    self.assertTrue(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))
                    self.bind_to_table(tunnel, is_ip6, 0)
                    self.assertFalse(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))
                    self.remove_peer(entry)
                    self.delete_tunnel(tunnel)
                finally:
                    self.registry.unregister(table.object_id(), self.logger)
                    table.remove_vpp_config()

    def test_gre_teib_sourced_peer_unbound(self):
        """a peer whose prefix the route table already holds keeps its route

        The adj fib is only ever created for a peer whose prefix the table
        does not source yet, so a static route to the peer added first makes
        that same adj fib a no-op: teib_adj_fib_add returns at teib.c:186-190
        without recording a table on the entry, which keeps INDEX_INVALID from
        :285. The table the peer goes in is the one the tunnel is bound to, so
        that is the table the route is added to and the tunnel that is bound.

        What this pins, and does not pin. Pinned: the static route is still
        there after the peer is deleted. Not pinned: that nothing was taken and
        nothing released. The unbind to table 0 runs before the delete, and
        teib_walk_table_bind's only guard is whether the entry's recorded table
        already equals the table the interface is going to (teib.c:418).
        INDEX_INVALID is not a real table, so the walk does not skip this entry:
        it calls teib_adj_fib_remove, which returns at :224 because the recorded
        table is INDEX_INVALID, and then teib_adj_fib_add for table 0, where
        nothing sources the prefix, so that add does install a FIB_SOURCE_ADJ
        entry, takes a lock and records table 0. By the delete, the recorded
        table and the binding are therefore the same again, and a lock has been
        taken and is released on the delete path. This case also cannot separate
        a remove that consults the recorded table from one that resolves the
        binding again, for the same reason it cannot in
        test_gre_teib_unbound_peer.

        So it guards the install check, which decides against taking a count
        and a lock when the prefix is already sourced, and it guards the static
        route against a release that drops or overwrites the peer's source.
        The FIB_SOURCE_ADJ count itself is visible to no route dump and checked
        only under a debug build, so this case cannot observe it directly.

        Every subTest stands on its own: table 1 is created empty for it, and
        the tunnel named here is the one that moves, since the adj fib follows
        it. In the v4 subTest the tunnel's IPv4 address comes off for the bind,
        because VPP refuses to move an interface that still has a global
        address of the family; the tunnel is configured for v4 only, so the v6
        subTest has no address of the family to take off. The bind to table 1
        is asserted. The route's next hop is picked by family, since a next hop
        of the other family is not a path VPP accepts.
        """
        for is_ip6 in (False, True):
            with self.subTest(is_ip6=is_ip6):
                table = VppIpTable(self, 1, is_ip6=is_ip6).add_vpp_config()
                try:
                    tunnel = self.make_tunnel(is_ip6, 0x12345678, multipoint=True)
                    self.bind_to_table(tunnel, is_ip6, 1)
                    self.assert_tunnels(tunnel)
                    peer = "198.19.0.5" if not is_ip6 else "2001:db8::5"
                    next_hop = self.pg0.remote_ip6 if is_ip6 else self.pg0.remote_ip4
                    route = VppIpRoute(
                        self,
                        peer,
                        128 if is_ip6 else 32,
                        [VppRoutePath(next_hop, self.pg0.sw_if_index)],
                        table_id=1,
                    ).add_vpp_config()
                    entry = self.make_peer(tunnel, is_ip6, peer)
                    self.bind_to_table(tunnel, is_ip6, 0)
                    self.remove_peer(entry)
                    self.assertTrue(route.query_vpp_config())
                    route.remove_vpp_config()
                    self.delete_tunnel(tunnel)
                finally:
                    self.registry.unregister(table.object_id(), self.logger)
                    table.remove_vpp_config()

    def test_gre_teib_tunnel_delete(self):
        """a tunnel takes its TEIB entries with it, index reuse included

        teib_entry_del is reachable only from teib_api.c and teib_cli.c, so a
        tunnel an operator deletes is not a path that ever ran it on a peer.
        Without teib.c's interface add/del callback the entry stays in the
        pool and in the hash keyed by a sw_if_index the pool then hands to the
        next interface created. The entry's te_peer_fib_index, its
        FIB_SOURCE_ADJ adj fib and the lock that count holds on that table
        stay behind with it, and a lookup for a peer on the index now names an
        interface that never had the entry.

        The tunnel is multipoint so the GRE delete path has entries to walk at
        all: vnet_gre_tunnel_delete runs gre_tunnel_delete_teib_walk only for
        TUNNEL_MODE_MP, and that walk drops the multipoint hash alias without
        deleting the entry. The peer is created while the tunnel is bound to
        table 1, so the adj fib and the FIB_SOURCE_ADJ lock are in table 1,
        and table 0 stays free of them for the assertions that follow.

        Deleting the interface runs the add/del callbacks at the low priority
        first, and ip4_sw_interface_add_del/ip6_sw_interface_add_del move the
        dying interface to table 0 there, which runs teib_walk_table_bind and
        re-homes the entry's adj fib and its count into table 0 before the
        teib callback at the high priority deletes the entry. So the adj fib is
        gone from both tables after the delete, and what the reused index is
        checked against is that the dump no longer lists the peer.

        The interface that takes the index over is created next, and only
        then is the dump read again: an entry left behind is keyed by the index
        alone, so it is listed against the new interface. What pins the hash
        slot is that the dump for the new interface lists no peer at all before
        the add: a stale key would be listed there. The add that follows is
        expected to succeed through the papi provider's default retval check,
        so a stale key answering ENTRY_ALREADY_EXISTS fails here too.

        The last subTest repeats this with an IPv6 link-local peer, the branch
        teib_adj_fib_remove sends through ip6_ll_table_entry_delete rather than
        fib_table_entry_path_remove. Its entry is in the tunnel's own
        link-local table, and the tunnel is given its own fe80::/128 before
        the peer, so the table holds two FIB_SOURCE_IP6_ND entries when the
        delete starts. Over that delete the count runs 2 -> 1 -> 0 -> 1 -> 0.
        At the low priority ip6_link_interface_add_del removes the
        interface's own /128, taking the count to 1, and then
        ip6_sw_interface_add_del binds the interface to table 0, which runs
        teib_walk_table_bind. That walk compares the entry's recorded table
        with the one the interface is moving to; a link-local entry still
        records INDEX_INVALID, which teib_entry_add set and the link-local
        branch of teib_adj_fib_add never changes, so the two differ, the guard
        does not fire, and the walk removes and re-adds the peer's /128: the
        remove takes the count to 0 and unlocks the table, and the add creates
        it again at 1. The high-priority callback then deletes the entry and
        takes the count to 0 for good, which is why the count reaching zero at
        the low priority does not strand the entry. What the subTest observes
        is the outcome of that sequence, the empty dump once the tunnel is
        gone and the reuse case after it; it reads no count, so the count
        above is what the code does, not something the assertions pin. That
        branch had no coverage: the suites that use a link-local peer remove
        it while the tunnel is still there. The peer is created through
        make_peer like the others, so its next hop is the pg0 remote address
        of its own family and the peer address is what puts this entry in the
        link-local path.
        """
        cases = [
            (False, "198.19.0.6"),
            (True, "2001:db8::6"),
            (True, "fe80:2::6"),
        ]
        for is_ip6, peer in cases:
            with self.subTest(peer=peer):
                table = VppIpTable(self, 1, is_ip6=is_ip6).add_vpp_config()
                try:
                    tunnel = self.make_tunnel(is_ip6, 0x12345678, multipoint=True)
                    self.bind_to_table(tunnel, is_ip6, 1)
                    link_local = peer.startswith("fe80:")
                    if link_local:
                        address = VppIpInterfaceAddress(self, tunnel, "fe80:1::1", 128)
                        address.add_vpp_config()
                        # the tunnel delete below takes the address with the
                        # interface, so there is nothing for teardown to remove
                        self.registry.unregister(address.object_id(), self.logger)
                    self.make_peer(tunnel, is_ip6, peer)
                    self.assertEqual(self.teib_peers_on(tunnel.sw_if_index), [peer])
                    if not link_local:
                        self.assertTrue(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))
                        self.assertFalse(self.peer_has_adj_fib(is_ip6, 0, peer, tunnel))

                    self.delete_tunnel(tunnel)
                    self.assertEqual(self.teib_peers_on(tunnel.sw_if_index), [])
                    if not link_local:
                        self.assertFalse(self.peer_has_adj_fib(is_ip6, 0, peer, tunnel))
                        self.assertFalse(self.peer_has_adj_fib(is_ip6, 1, peer, tunnel))

                    reused = self.make_tunnel(is_ip6, 0x12345678, multipoint=True)
                    self.assertEqual(reused.sw_if_index, tunnel.sw_if_index)
                    self.assertEqual(self.teib_peers_on(reused.sw_if_index), [])
                    self.make_peer(reused, is_ip6, peer)
                    self.assertEqual(self.teib_peers_on(reused.sw_if_index), [peer])
                    if not link_local:
                        self.assertTrue(self.peer_has_adj_fib(is_ip6, 0, peer, reused))
                    self.delete_tunnel(reused)
                finally:
                    self.registry.unregister(table.object_id(), self.logger)
                    table.remove_vpp_config()

    def packet(self, is_ip6, key):
        outer = (
            IPv6(src=self.pg0.remote_ip6, dst=self.pg0.local_ip6)
            if is_ip6
            else IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
        )
        header = GRE(key_present=1, key=key) if key else GRE()
        return (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / outer
            / header
            / IP(src="198.18.0.2", dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=4321)
            / Raw(b"GRE TEIB ownership")
        )

    def assert_ingress(self, is_ip6, owner, *other_tunnels):
        before = owner.get_rx_stats()
        others_before = [tunnel.get_rx_stats() for tunnel in other_tunnels]
        packets = [self.packet(is_ip6, owner.t_gre_key)] * 3
        received = self.send_and_expect(self.pg0, packets, self.pg1)
        for packet in received:
            self.assertFalse(packet.haslayer(GRE))
            self.assertEqual(packet[IP].dst, self.pg1.remote_ip4)
            self.assertEqual(bytes(packet[Raw]), b"GRE TEIB ownership")
        self.assertEqual(owner.get_rx_stats() - before, len(packets))
        for tunnel, count in zip(other_tunnels, others_before):
            self.assertEqual(tunnel.get_rx_stats(), count)

    def check_p2p_precedence(self, is_ip6, key, p2p_first):
        if p2p_first:
            p2p = self.make_tunnel(is_ip6, key)
        multipoint = self.make_tunnel(is_ip6, key, multipoint=True)
        first = self.make_peer(multipoint, is_ip6, "198.19.0.2")
        if not p2p_first:
            self.assert_ingress(is_ip6, multipoint)
            p2p = self.make_tunnel(is_ip6, key)
        self.assert_tunnels(p2p, multipoint)
        self.assert_ingress(is_ip6, p2p, multipoint)

        first.remove_vpp_config()
        self.assertFalse(first.query_vpp_config())
        self.assert_tunnels(p2p, multipoint)
        self.assert_ingress(is_ip6, p2p, multipoint)
        first.add_vpp_config()
        second = self.make_peer(multipoint, is_ip6, "198.19.0.3")
        self.assert_ingress(is_ip6, p2p, multipoint)

        self.delete_tunnel(p2p)
        self.assert_tunnels(multipoint)
        self.assert_ingress(is_ip6, multipoint)
        first.remove_vpp_config()
        self.assertFalse(first.query_vpp_config())
        self.assertTrue(second.query_vpp_config())
        self.assert_ingress(is_ip6, multipoint)

        p2p = self.make_tunnel(is_ip6, key)
        self.assert_tunnels(p2p, multipoint)
        self.assert_ingress(is_ip6, p2p, multipoint)
        second.remove_vpp_config()
        self.assert_ingress(is_ip6, p2p, multipoint)
        self.delete_tunnel(multipoint)
        self.assert_tunnels(p2p)
        self.assert_ingress(is_ip6, p2p)
        self.delete_tunnel(p2p)

        multipoint = self.make_tunnel(is_ip6, key, multipoint=True)
        first = self.make_peer(multipoint, is_ip6, "198.19.0.2")
        self.assert_ingress(is_ip6, multipoint)
        first.remove_vpp_config()
        self.send_and_assert_no_replies(self.pg0, [self.packet(is_ip6, key)])
        self.delete_tunnel(multipoint)
        self.assertEqual(list(self.vapi.gre_tunnel_v2_dump(sw_if_index=0xFFFFFFFF)), [])

    def test_gre_teib_ipv4(self):
        """IPv4 keyless and keyed P2P precedence in both creation orders"""
        for key in (0, 0x12345678):
            for p2p_first in (True, False):
                with self.subTest(key=key, p2p_first=p2p_first):
                    self.check_p2p_precedence(False, key, p2p_first)

    def test_gre_teib_ipv6(self):
        """IPv6 keyless and keyed P2P precedence in both creation orders"""
        for key in (0, 0x12345678):
            for p2p_first in (True, False):
                with self.subTest(key=key, p2p_first=p2p_first):
                    self.check_p2p_precedence(True, key, p2p_first)

    def test_gre_teib_cross_mp(self):
        """Conflicting MP aliases preserve their owner and restore a survivor

        The first tunnel is deleted while its peer is configured, and the
        teib.c interface add/del callback deletes that peer with it: the entry
        is keyed by the index the delete frees, and the dump must not list it
        against whichever interface takes the index next. The re-created
        tunnel gets that index back, is listed with no peer, and takes the
        same peer again.
        """
        for is_ip6 in (False, True):
            table = VppIpTable(self, 1, is_ip6=is_ip6).add_vpp_config()
            for key in (0, 0x12345678):
                with self.subTest(is_ip6=is_ip6, key=key):
                    first = self.make_tunnel(is_ip6, key, multipoint=True)
                    second = self.make_tunnel(is_ip6, key, multipoint=True, table=1)
                    first_peer = self.make_peer(first, is_ip6, "198.19.0.2")
                    second_peer = self.make_peer(second, is_ip6, "198.19.0.2")
                    self.assert_tunnels(first, second)
                    self.assert_ingress(is_ip6, first, second)
                    second_peer.remove_vpp_config()
                    self.assert_ingress(is_ip6, first, second)
                    second_peer.add_vpp_config()
                    self.assert_ingress(is_ip6, first, second)
                    previous_index = first.sw_if_index
                    self.delete_tunnel(first)
                    self.assertFalse(first_peer.query_vpp_config())
                    self.registry.unregister(first_peer.object_id(), self.logger)
                    self.assert_tunnels(second)
                    self.assert_ingress(is_ip6, second)
                    first = self.make_tunnel(is_ip6, key, multipoint=True)
                    self.assertEqual(first.sw_if_index, previous_index)
                    self.assertEqual(self.teib_peers_on(first.sw_if_index), [])
                    first_peer = self.make_peer(first, is_ip6, "198.19.0.2")
                    self.assert_tunnels(first, second)
                    self.assert_ingress(is_ip6, second, first)
                    second_peer.remove_vpp_config()
                    self.assert_ingress(is_ip6, first, second)
                    self.delete_tunnel(first)
                    self.delete_tunnel(second)
            table.remove_vpp_config()


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
