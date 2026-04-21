#!/usr/bin/env python3
"""Ryu SDN controller for Mininet/OpenFlow demos.

Features:
- OpenFlow 1.3 controller-switch interaction
- Explicit match-action flow installation
- packet_in handling and MAC learning
- Demo policy: block ICMP from 10.0.0.1 -> 10.0.0.3
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import arp, ethernet, ether_types, ipv4, packet
from ryu.ofproto import ofproto_v1_3


class TrafficPolicyController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # Scenario policy for demo: blocked vs allowed.
    BLOCK_SRC_IP = "10.0.0.1"
    BLOCK_DST_IP = "10.0.0.3"
    BLOCK_IP_PROTO = 1  # ICMP

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(mod)

    def add_drop_flow(self, datapath, priority, match, idle_timeout=0, hard_timeout=0):
        # Drop action is represented by empty action list.
        self.add_flow(
            datapath=datapath,
            priority=priority,
            match=match,
            actions=[],
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table-miss: send unmatched packets to controller.
        miss_match = parser.OFPMatch()
        miss_actions = [
            parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)
        ]
        self.add_flow(datapath, priority=0, match=miss_match, actions=miss_actions)

        # Explicit block rule for Scenario A (blocked traffic).
        block_match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=self.BLOCK_SRC_IP,
            ipv4_dst=self.BLOCK_DST_IP,
            ip_proto=self.BLOCK_IP_PROTO,
        )
        self.add_drop_flow(datapath, priority=200, match=block_match)

        self.logger.info(
            "Switch %s connected. Installed table-miss + ICMP block (%s -> %s)",
            datapath.id,
            self.BLOCK_SRC_IP,
            self.BLOCK_DST_IP,
        )

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})

        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src = eth.src
        dst = eth.dst

        # Learn source MAC on ingress port.
        self.mac_to_port[dpid][src] = in_port

        # Default behavior: L2 learning switch.
        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # Parse L3 headers for policy visibility and explicit IP flow rules.
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        arp_pkt = pkt.get_protocol(arp.arp)

        # If packet matches blocked policy and was not dropped yet, enforce drop rule.
        if ip_pkt and ip_pkt.proto == self.BLOCK_IP_PROTO:
            if ip_pkt.src == self.BLOCK_SRC_IP and ip_pkt.dst == self.BLOCK_DST_IP:
                block_match = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=ip_pkt.src,
                    ipv4_dst=ip_pkt.dst,
                    ip_proto=ip_pkt.proto,
                )
                self.add_drop_flow(datapath, priority=250, match=block_match, idle_timeout=60)
                self.logger.info("Blocked ICMP packet: %s -> %s", ip_pkt.src, ip_pkt.dst)
                return

        # Install explicit forwarding flows only for known destinations.
        if out_port != ofproto.OFPP_FLOOD:
            if ip_pkt:
                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=ether_types.ETH_TYPE_IP,
                    ipv4_src=ip_pkt.src,
                    ipv4_dst=ip_pkt.dst,
                    ip_proto=ip_pkt.proto,
                )
                self.add_flow(datapath, priority=100, match=match, actions=actions, idle_timeout=30)
            elif arp_pkt:
                match = parser.OFPMatch(
                    in_port=in_port,
                    eth_type=ether_types.ETH_TYPE_ARP,
                    arp_spa=arp_pkt.src_ip,
                    arp_tpa=arp_pkt.dst_ip,
                )
                self.add_flow(datapath, priority=90, match=match, actions=actions, idle_timeout=15)
            else:
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
                self.add_flow(datapath, priority=10, match=match, actions=actions, idle_timeout=20)

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=msg.data,
        )
        datapath.send_msg(out)
