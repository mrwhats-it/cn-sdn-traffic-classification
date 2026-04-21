# Traffic Classification System

This project classifies network traffic by protocol type from a `.pcap` capture file.

## Features

- Identify packets by protocol: `TCP`, `UDP`, `ICMP` (and `OTHER`)
- Maintain packet and byte statistics
- Display packet-level classification results
- Analyze traffic distribution by packet count and bytes

## Usage

```bash
python3 traffic_classification.py /path/to/capture.pcap
```

Optional:

```bash
python3 traffic_classification.py /path/to/capture.pcap --limit 50
```

- `--limit 50` shows only first 50 packet rows while statistics still use all packets.

## Notes

- Input format: classic libpcap (`.pcap`) with Ethernet + IPv4 packets.
- Protocol classification is based on IPv4 protocol number:
  - `6` -> `TCP`
  - `17` -> `UDP`
  - `1` -> `ICMP`
  - any other value -> `OTHER`

## SDN Controller Demo (Ryu + Mininet)

Controller file:

- `ryu_sdn_controller.py`

### 1) Start Ryu controller

```bash
cd /home/alexa/Projects/cn-sdn
ryu-manager ryu_sdn_controller.py
```

### 2) Start Mininet with OpenFlow 1.3

In another terminal:

```bash
sudo mn --topo linear,3 --controller remote,ip=127.0.0.1,port=6633 --switch ovsk,protocols=OpenFlow13
```

Hosts are typically `h1`, `h2`, `h3` with IPs `10.0.0.1`, `10.0.0.2`, `10.0.0.3`.

### 3) Scenario A (Blocked)

Policy in controller blocks ICMP from `10.0.0.1` to `10.0.0.3`.

```bash
mininet> h1 ping -c 3 h3
```

Expected: ping should fail or show packet loss due to drop rule.

### 4) Scenario B (Allowed)

Traffic not matching block policy is forwarded.

```bash
mininet> h1 ping -c 3 h2
mininet> h2 iperf -s &
mininet> h1 iperf -c h2 -t 5
```

Expected: ping succeeds and iperf shows measurable throughput.

### 5) Validation commands

Check installed flow rules:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

Observe controller logs in `ryu-manager` output for `packet_in` and blocked ICMP events.

Optional packet capture (for Wireshark):

```bash
sudo tcpdump -i any -w sdn_demo.pcap
```

Then open `sdn_demo.pcap` in Wireshark to verify allowed and blocked traffic behavior.
