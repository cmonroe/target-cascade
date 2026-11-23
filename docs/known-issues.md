# Known Issues

This file keeps the items that have no ticket of their own: minor faults,
limits and open questions. When an item gets a Polarion ticket, the ticket
becomes its record and the entry leaves this file.

## The bridge refuses every outside MLD querier while it cannot query itself

**Status:** Known, not addressed. Found on 2026-10-01 and 2026-10-02 during
the work on SDG-9671, on an SDG-8612 and an SDG-8733v with image 26.9.0.101,
kernels 6.18.52 and 6.18.54. The SDG-9671 description states that mainline
has the same code.

### Symptom

A bridge multicast context with `mcast_querier 1`, on a bridge without an
IPv6 address, records no outside MLD querier. `mcast_querier_ipv6_addr`
stays `::`, and the bridge floods IPv6 multicast to every port of the VLAN.

After the bridge accepts a querier once, for example after
`multicast_querier` was 0 for a while, it accepts that querier again until
the bridge is created again. So a runtime test hides the fault until a
reboot.

### Root cause

From `net/bridge/br_multicast.c`:

- `br_ip6_multicast_alloc_query()` finds no IPv6 source address and makes
  no query. `br_multicast_send_query()` starts the own query timer all the
  same.
- `br_multicast_select_querier()` accepts an IPv6 querier only when its
  address is lower than or equal to the stored address, which is `::`, or
  when neither the own nor the other query timer runs. So it refuses every
  querier.
- `__br_multicast_querier_exists()` ignores the own querier while the bridge
  has no IPv6 address, so for IPv6 no querier exists.
- A query that the bridge device sends itself, such as the query of
  `mcproxy` on a VLAN device of `br0`, is stored with port 0.
  `br_multicast_send_query()` clears the stored address only when the port
  is not 0. So the address stays, and an equal address passes.

### Why it is left alone

`set_fast_leave.sh` (bsp-scripts) turns on per-VLAN snooping on `br0`
(SDG-9671). It sets `mcast_querier 0` on the VLANs where `mcproxy` queries,
so the own query timer does not run there. In the other VLANs nobody sends
an MLD query, so the fault only keeps the IPv6 flood there. The flood keeps
neighbour discovery working (SDG-9685).

### Direction

Let `br_multicast_select_querier()` accept an IPv6 querier while the bridge
cannot send its own query, or let `br_multicast_send_query()` leave the own
timer stopped when it sent no query. Mainline has the same code, so the
change can go to netdev. Do not ship it on a `br0` without per-VLAN
snooping: a querier of one VLAN would then turn on IPv6 snooping in every
VLAN (SDG-9685).

## A stats read sets the flow timeout from a lastused that means nothing

**Status:** Known, not addressed. Found on 2026-10-21 during the work on
SDG-10147, on an SDG-8712v with image 26.11.0.101, kernel 6.18.55. Mainline
has the same code in `flow_offload_work_stats()`.

### Symptom

A flow whose two directions stay on the CPU, so that the PPE never binds its
entry, leaves the flowtable about 4 s after its last packet, not 30 s after
it. A UDP flow with one packet every 2 s in each direction left the
flowtable at 185 s, 4 s after its last packet. The flow had been offloaded
at 49 s.

### Root cause

- `flow_offload_work_stats()` sets `flow->timeout` to
  `max_t(u64, flow->timeout, lastused + timeout)`. `flow->timeout` is u32,
  and `INITIAL_JIFFIES` puts the 64-bit jiffies above 2^32 five minutes
  after boot. From then on, the maximum always takes the second value, so
  the read can also shorten the timeout.
- The MediaTek driver takes `lastused` from the timestamp in
  `entry->data.ib1` (`__mtk_foe_entry_idle_time()`). For an entry that never
  bound, that value has no meaning. In the test above, it was about the
  time of the offload.
- `nf_flow_offload_stats()` queues this read when the software path did not
  refresh the flow for 3 s. The read then puts the timeout of the idle flow
  in the past, and the next gc pass tears the flow down.
- From the code, not tested: the timestamp of NETSYS v2 and later has 8 bits
  (`MTK_FOE_IB1_BIND_TIMESTAMP_V2`). After it wraps, the same read can also
  keep an idle flow longer than its timeout.

### Why it is left alone

The flow goes back to the slow path, and the flowtable takes it again at
its next packets. Conntrack keeps the connection and its counts. The
SDG-10147 patch keeps its poll for the counters away from the timeout: on an
active flow, the same overwrite tore a flow down three times in 135 s.

### Direction

Compare the two timeouts as u32 with wrap (`(s32)(new - old) > 0`), and take
`lastused` only from a direction that reported packets in the read. Mainline
has the same code, so the change can go to netfilter-devel.

## A write to the mtkreg debugfs file reports Bad address

**Status:** Known, minor. Found on 2026-10-26 during the work on SDG-10260, on
an SDG-8716v with image 26.11.0.101 r37706+1, kernel 6.18.55.

### Symptom

Each write of `regrd <reg>` or `regwr <reg> <val>` to
`/sys/kernel/debug/mtkreg/regrdwr` fails in the shell with `write error: Bad
address`, and the command exits with status 1. The write still takes effect:
a `regrd` selects the register for the next read, and a `regwr` changes the
register. Read-backs confirmed both.

### Root cause

Not known. `mtk_common_reg_write()` in patch 990-40-02 returns `-EFAULT` only when
`sscanf()` finds no command or an unknown command, and neither applies to
these writes. The unit has no `strace`, so the system call was not traced.

The debugfs proxy (`FULL_PROXY_FUNC()` in `fs/debugfs/file.c`) passes on the
return value of the handler and does not make `-EFAULT` itself. So the error
comes from the handler.

One path in the handler explains the symptom; it is not confirmed on a unit.
If the shell issues a second `write()` on the same open file, `*ppos` is no
longer 0. `simple_write_to_buffer()` then copies the data at that offset, so
`regbuf[0]` stays NUL, `sscanf()` finds no command, and the handler returns
`-EFAULT`. The first `write()` already did the work. The handler also ignores
the return value of `simple_write_to_buffer()`.

### Why it is left alone

`stealth_control` in bsp-scripts calls `/usr/srg/scripts/mtkreg` and ignores
its exit status. So for that user, the fault adds an error line on stderr and
nothing else.

`mtkstats.sh` in `files.polecat` of bsp-scripts writes `mib_work_delay <n>` to
the same file. The 6.18 handler knows only `regrd` and `regwr`, so that write
always fails and has no effect. That is a separate fault of the script.

### The same symptom on the qdma_txq files

On 2026-11-20, during the work on SDG-13526, on an SDG-8612 with image
26.11.3.101, kernel 6.18.60: each `echo "<7 values>" >
/sys/kernel/debug/mtk_eth/qdma_txq6` failed with `write error: Bad address`.
Read-backs of the file confirmed that both writes changed the queue.

The handler is `mtk_qdma_queue_write()` in `mtk_ppe_debugfs.c` (patch
990-34-02). It ignores `*offset`, and it returns `-EFAULT` when `sscanf()`
finds fewer than 7 values. A second `write()` that carries only the newline
gives that result after the first `write()` did the work. This is not
confirmed on a unit.

### Direction

Trace the `write()` calls with `strace` on a unit, and count them for one
`echo`. If the shell writes twice, make the handler parse from offset 0 of the
current write, or reject a write with `*ppos` other than 0. Apply the same
change to `mtk_qdma_queue_write()`.

## A failed runtime change to mxl862xx-8021q leaves port maps on freed bridge ports

**Status:** Known, minor, not tested on a unit. Found on 2026-10-26 in a code
review for SDG-10261, in the mxl862xx driver of the 6.18 kernel.

### Root cause

In `mxl862xx_change_tag_protocol()`, the `DSA_TAG_PROTO_MXL862_8021Q` branch
first calls `mxl862xx_refresh_cpu_targets()`. That call points the bridge port
map and the link-local trap of each user port at its virtual bridge port. If a
later step fails, the branch calls `mxl862xx_teardown_tag_8021q()`, which frees
the virtual bridge ports, and `err_restore` restores only `priv->tag_proto`.

The DSA core then calls `change_tag_protocol()` again with the old protocol
(`dsa_tree_change_tag_proto()` in `net/dsa/dsa.c`). The `DSA_TAG_PROTO_MXL862`
branch skips `mxl862xx_refresh_cpu_targets()`, because `ds->tag_8021q_ctx` is
already NULL. So the user ports keep port maps and traps that name freed
bridge ports. The code of the driver comes from patch 760-09 in
`target/linux/generic/pending-6.18` of internal-lede.

### Why it is left alone

Only a change of the tag protocol at run time reaches this path, and only when
the change fails. At boot, a failure fails the probe.

### Direction

Call `mxl862xx_refresh_cpu_targets()` in the error path after the teardown, or
in the `DSA_TAG_PROTO_MXL862` branch also when `ds->tag_8021q_ctx` is NULL.

## In special tag mode reached at run time, a LAN host gets no DHCP lease

**Status:** Known, minor. Found on 2026-10-26 during the tests for SDG-10261,
on an SDG-9000 with build 26.11.0.101 of that date, kernel 6.18.55. A build
without patch 990-50-05 shows the same result.

### Symptom

After a change of the tag protocol of the MxL862xx switch from
`mxl862xx-8021q` to `mxl862xx` at run time, a Raspberry Pi on a LAN port
gets no lease. dnsmasq logs each DHCPDISCOVER and sends a DHCPOFFER, and the
host never sends a DHCPREQUEST. ping6 to the IPv6 link-local addresses of the
host and of a satellite fails. A broadcast ARP to a satellite and unicast to it
work. After the change back to `mxl862xx-8021q`, the host gets its lease at
once.

### Root cause

Not known. Frames from the host reach the LAN port, so the loss is on the way
from the CPU to the port. The test did not show whether the switch drops the
DHCPOFFER or sends it changed.

### Why it is left alone

The device tree of the SDG-9000 selects `mxl862xx-8021q`, so only a change of
the tag protocol at run time reaches special tag mode.

### Direction

Capture on the LAN host during special tag mode, and compare the DHCPOFFER
with the frame that the host sends in tag_8021q mode.

## The trap CPU port fix of the EN7581 is not checked on the AN7583

**Status:** Open question, no unit. Recorded on 2026-10-26 after the work on
SDG-10260.

Patch 990-40-05 adds the EN7581 to the switches that get the trap CPU port in
`MT753X_MFC`, in `mt753x_conduit_state_change()`. The mt7530 driver treats the
AN7583 like the EN7581 in the other places: the CPU port map in `MT7531_CFC`,
and the setup path. So the AN7583 probably discards trapped BPDUs in the same
way. Nobody tested it, and the lab has no AN7583 unit.

### Direction

On an AN7583 unit, put two switch ports in a VLAN-aware bridge with STP. Read
`RxFiltering`, the `received tcn bpdu` lines and `MT753X_MFC` bits 7:0. If the
fault shows, add `ID_AN7583` to the list in patch 990-40-05, and test again,
also with a cable between two ports. The `airoha` target of OpenWrt needs the
patch in its own patch directory too.

## The MxL862xx STP fixes are not checked on Mount Shasta

**Status:** Open question, no unit. Recorded on 2026-10-26 after the work on
SDG-10261.

Patches 990-50-04 and 990-50-05 were tested on the SDG-9000, which uses the
`mxl862xx-8021q` tagger. The Mount Shasta 9000A (MxL86289I) and 9000B
(MxL86249I) use the same driver. No work area has a device tree for them, so
their tagger is not known, and the lab has no unit.

### Direction

Read the tagger in the device tree when it exists. With `mxl862xx-8021q`, both
patches apply. With the special tag tagger, 990-50-04 applies, and the delay
of BPDUs from the host in that mode is not tested. Then repeat the tests of
SDG-10261: the first BPDU at a peer after link up, and `received tcn bpdu` on
the unit.

## An image step run alone packs the FIT twice into the .sos

**Status:** Known, minor, reproduced. Recorded on 2026-10-29 during the work
on SDG-13044. Scott Iveland saw a .sos of 116.6 MB in 2026-09, after he ran
the image step alone after a full build. The size alone does not prove the
double FIT: an allcdts .sos of a full build is also about 116 MB.

Reproduced on 2026-11-21 during the work on SDG-13599, with a polecat build
of smartrg-master (27.2.0.101) from nothing, then `make target/install`
alone:

| File | After the full build | After the image step alone |
| --- | --- | --- |
| `root.squashfs` in the kernel build directory | 81,197,532 bytes | 103,040,416 bytes |
| `.sos` | 102,468,192 bytes | 124,326,273 bytes |

The squashfs grew by 21,842,884 bytes. The FIT of the full build stayed in
`TARGET_DIR/Boot/fit-multi.itb` and has 22,129,923 bytes; squashfs compresses
it a little.

### Symptom

The .sos is about 20 MB larger than a .sos of a full build. The root file
system in it holds `/Boot/fit-multi.itb`, and the .sos also carries the same
FIT as its `Boot/fit-multi.itb` member.

### Root cause

`Build/SrgDiskSquashfs` in `cascade/image/cascade.mk` uses the generic
`root.squashfs` of `TARGET_DIR` as the root file system of the .sos. After
that, it copies the FIT into `TARGET_DIR/Boot` for the squashfs of the .img.
`Image/Prepare` in `cascade/image/Makefile` creates `TARGET_DIR/Boot`, but
does not empty it.

A full build is not affected: `package/install` in the OpenWrt tree
removes `TARGET_DIR` and installs it again before the image step. An image
step run alone, for example `make target/linux/install`, finds the FIT of
the previous build in `TARGET_DIR/Boot` and packs it into the generic
`root.squashfs`.

### Why it is left alone

Only an image step run alone reaches the fault. `sos bld` and the release
builds run `package/install` first.

### Direction

Remove `$(TARGET_DIR)/Boot/fit-multi.itb` in `Image/Prepare`, before the
generic `root.squashfs`. Then run the image step alone after a full build,
and compare the size of `root.squashfs.run` with the size after a full build.

## iperf3 from an SDG-8716v to its SDG-9000 controller ends with "unable to receive results"

**Status:** Known, not investigated. Found on 2026-11-06 on the SDG-8716v
satellite of an SDG-9000, with a wired backhaul. Both units ran 26.11
images r37973 and r38066 (26.11.1.101), kernel 6.18.60, iperf 3.22.

### Symptom

An iperf3 client on the SDG-8716v tests to an iperf3 server on the LAN
address of the SDG-9000. Data passes at about 945 Mb/s. At the end of the
test the client prints:

```
iperf3: error - unable to receive results:
```

The server then stays busy. Each later client, from every satellite, gets
`the server is busy running a test`, until the server is started again.

- With r38066, 7 of 9 tests failed. Each test had its own server start.
- With r37973, 3 of 5 tests failed.
- With an r38066 kernel of the SDG-9000 without patch 726, 1 of 1 test
  failed. So the WAN fault of SDG-13288 is not the cause.
- iperf3 from the SDG-8716v to a host behind the SDG-9000 WAN passed in
  every test. iperf3 from the five other satellites to the SDG-9000 passed
  too.

### Root cause

Not known. The data connection ends normally. The results exchange on the
control connection does not end. Only tests that end on the CPU of the
SDG-9000 failed; forwarded traffic passed.

### Why it is left alone

Only an iperf3 test between the two units showed it. No user traffic was
seen to fail.

### Direction

- Capture the control connection on both units with `tcpdump`, and find the
  results message that does not arrive.
- Run the server on the SDG-8716v and the client on the SDG-9000.
- Run the test from the SDG-8716v to another satellite.

## The AQR113C resume and suspend still wait for the busy bit after no write

**Status:** Known, not addressed. Found on 2026-11-11 during the work on
SDG-13310, on an SDG-8733v with image 27.2.0.101, kernel 6.18.60.

### Symptom

None seen. After the SDG-13310 patch (990-15-10), each `lan1` up on an
SDG-8733v still runs two busy waits from the resume calls. ftrace counted
2 in each of 300 `lan1` cycles. No wait timed out in the soak of SDG-13310.

### Root cause

From `drivers/net/phy/aquantia/aquantia_main.c` and
`drivers/net/phy/phy_device.c`:

- `aqr_gen1_resume()` clears `MDIO_CTRL1_LPOWER` with `phy_clear_bits_mmd()`,
  then calls `aqr_gen1_wait_processor_intensive_op()`.
  `aqr_gen1_suspend()` does the same with a set of the bit.
- `phy_clear_bits_mmd()` writes nothing when the bit is already clear, but
  the wait runs in both cases. This is the pattern that SDG-13310 removed
  from `aqr_gen4_config_init()`.
- At a port open, `phy_attach_direct()` calls `phy_resume()`, and
  `phy_start()` calls `__phy_resume()` again. The second call finds
  `LPOWER` clear, so its wait follows no write.
- Neither caller reads the result. A timeout logs "timeout:
  processor-intensive MDIO operation" and leaves `phydev->suspended` set; the
  port opens.

### Why it is left alone

A timeout in these waits does not fail the attach (from the source above).
The field failure of SDG-13310 came from the wait in
`aqr_gen4_config_init()`, whose result does fail the attach.

### Direction

Use `phy_modify_mmd_changed()` in `aqr_gen1_resume()` and
`aqr_gen1_suspend()`, and wait only when it returns 1, as patch 990-15-10
does. Mainline has the same code, so the change can go to netdev together
with 990-15-10.

## An AQR113C lan1 drops once after its first link-up when an AQR113C partner boots

**Status:** Known, not investigated. Found on 2026-11-09 during the work on
SDG-13310, on an SDG-8733v and an SDG-8734v with image 27.2.0.101,
kernel 6.18.60. Seen again on 2026-11-12 with the SDG-13310 patch.

### Symptom

`lan1` of an SDG-8733v was cabled to `lan1` of an SDG-8734v, and both units
rebooted, the SDG-8734v 4 s after the SDG-8733v. In 18 of 20 cycles on
2026-11-12, `lan1` of the SDG-8733v went down once, 1.0 to 10.3 s after its
first link-up, and came up at 10 Gb/s again 5.3 s later:

```
lan1: Link is Up - 10Gbps/Full - flow control off
lan1: Link is Down
lan1: Link is Up - 10Gbps/Full - flow control rx/tx
```

On 2026-11-09, without the patch, the unit that stayed up saw the same
sequence each time its partner rebooted. With a 10G Linux host as the
partner, `lan1` came up once in each of 60 reboots, with no drop.

### Root cause

Not known. The first link-up reports no pause, and the second reports
pause in both directions, so a second autonegotiation runs after the first
link. Nobody checked which side starts it.

### Why it is left alone

The port is down for about 5 s, only at a boot of one of the two units, and
then stays up. It does not fail the attach.

### Direction

Log the autonegotiation advertisement (7.10, 7.20) and the link partner
ability (7.13, 7.21) of both PHYs at each link change in a paired reboot.
Then compare them with the time of the `config_aneg` call of each side.

## After an unbind and a bind of mtk_soc_eth, wan of an SDG-8610 stays down

**Status:** Known, not addressed. Found on 2026-11-16 during the retest of
SDG-13436, on an SDG-8610 hw B2 with image 26.11.3.101 (smartrg-B26_11 with
the three SDG-13436 commits), kernel 6.18.60, with an SFP module in the cage.

### Symptom

After `echo 15100000.ethernet > .../mtk_soc_eth/unbind` and a bind, `lan`
comes back, but `wan` stays down. The first open of `wan` fails at once:

```
wan: validation of  with support 0000000,00000000,00000000,00006000 and advertisement 0000000,00000000,00000000,00000000 failed: -EINVAL
wan: mtk_open: could not attach PHY: -22
Ethernet mux: switched to channel 1
```

60 s later `wan` was still down, and netifd showed the interface with
`up` false and `pending` false. `ifup wan` brought it back on the SFP
channel. There was no oops in two runs.

### Root cause

- `phy_device_remove()` asserts the reset of the PEF7071 (`phy24`,
  `reset-gpios` on GPIO 39) at the unbind.
- At the next probe, `fwnode_mdiobus_register_phy()` reads the PHY ID with
  `get_phy_device()`, because the compatible of `phy24` has no
  `ethernet-phy-id` value. `phy_device_register()` deasserts the reset only
  after that read. The ID reads 0x00000000, and `mdio-bus:18` gets no
  driver.
- netifd opens `wan` 9 to 35 ms after the registration of the netdev. The
  first mux poll runs 3000 ms after `mtk_add_mux()`, so the open runs on
  channel 0 and finds no usable PHY.
- The poll then switches to channel 1. `mtk_mux_mac_start()` opens only a
  running port, and netifd does not repeat a failed ifup.

That GPIO 39 keeps its asserted level after the remove releases it is an
inference; the ID of 0 is the evidence. Source: the kernel log of the two
runs, `/sys/bus/mdio_bus/devices/mdio-bus:18`, and the 6.18.60 source of
`drivers/net/mdio/fwnode_mdio.c` and `drivers/net/phy/phy_device.c`.

### Why it is left alone

Only an unbind of the driver reaches this state. At a boot, the PEF7071
answers its ID read, and netifd opens `wan` about 50 s after the first mux
poll, so the port opens once, on the channel that the poll selected.

### Direction

Give `phy24` the compatible `ethernet-phy-idd565.a401`. The kernel then
creates the PHY device without the ID read, and `phy_device_register()`
releases the reset before the driver probe.
0xD565A401 is the ID of the PEF7071 v1.5 and v1.6 in `intel-xway.c`; the
SDG-8610 under test binds to that entry at boot. Check the PHY revision of
the shipped SDG-8610 units first, because v1.3 and v1.4 have other IDs.

## an8855 isolates a port in one direction only

**Status:** Known, not addressed. Found on 2026-11-19 by a code review
during the work on SDG-4597, kernel 6.18.60. No SmartOS device tree uses
the an8855.

### Symptom

Two isolated bridge ports of an an8855 switch cannot reach each other in
one direction only. The port that got `BR_ISOLATED` last can still send to
each port that was isolated before it, for example an ARP request or a UDP
stream. A ping between the two ports fails, because the reply is blocked.

### Root cause

From `drivers/net/dsa/an8855.c`, in `an8855_update_port_member()`:

- The loop adds each bridge member to `port_mask` before it checks
  isolation. Only the port maps of the other ports drop the isolated
  port.
- The last write puts `port_mask` into the port map of the port itself,
  so that map keeps every bridge member, isolated or not.

`mt7530_update_port_member()` and `__mxl862xx_set_bridge_port()` skip an
isolated pair in both directions, so they do not have the fault.

### Why it is left alone

No SmartOS product has an an8855. The driver is built only because the
cascade kernel config enables it.

### Direction

Add a port to `port_mask` only when `!(isolated && other_isolated)`. Test
it with a one-way stream, not with a ping.

## A rate cap that appears later does not reach an offloaded flow on NETSYS v3

**Status:** Known, minor, not tested on a unit. Found on 2026-11-20 in a code
review for SDG-13526, in the mtk_eth_soc driver of the 6.18 kernel.

### Root cause

On NETSYS v3, `mtk_flow_set_output_device()` stamps the QID of the egress
queue into a flow only when that queue has a rate cap
(`mtk_queue_has_rate_cap()`, patch 990-32-04). Without the stamp, the flow
bypasses HQoS. The driver reads the cap once, when it sets up the flow, and
`mtk_set_queue_speed()` does not touch offloaded flows. So when a link change
gives the queue a cap later, for example when a DSA port drops below the speed
of its conduit, the existing flows go on without the cap until they are set
up again.

The header of 990-32-04 says that flows "are re-stamped automatically when
mtk_set_queue_speed() later programs a cap". No driver code does that. The
review did not check whether nf_flowtable removes and adds the flows after a
link change, which would make the header true.

### Why it is left alone

Only NETSYS v3 (MT7988, MT7987) bypasses HQoS. The fault needs a cap that
appears while flows exist, and it ends when the flows are set up again.

### Direction

Check whether nf_flowtable sets up the flows again after a link change of the
egress port. If it does not, flush or stamp again the flows of the queue in
`mtk_device_event()` when the cap changes. Else correct the header of
990-32-04.

## A port out of the bridge offload gets no host entries on the CPU port

**Status:** Known, a limit of the SDG-13552 change. Found on 2026-11-19 by
a code review of patch 990-09-04, kernel 6.18.60. Not seen on a unit.

### Symptom

A switch has no entry of its own for a host behind a port that DSA took
out of the bridge offload (`unoffload_isolated_ports`, for an isolated
bridge port). From the code, not measured:

- A host that the switch does not know is reached only by unknown-unicast
  flooding. The flood goes to the CPU port and to each other port of the
  VLAN that is in the port map of the sender and has flooding on.
- If the CPU port is not a member of the VLAN of that port, the switch
  drops the traffic to the host.
- On a satellite with a second wired mesh link, the switch also copies
  the downstream traffic of a wired guest host onto that link. The tests
  of SDG-13552 do not have that layout.
- A host that moves from another port of the switch to that port keeps
  its learned entry on the old port until the entry ages out. Until then,
  the switch sends the traffic to the host to the old port.
- A host that moves from a foreign port keeps its host entry towards the
  CPU; see the next entry.

### Root cause

- `__switchdev_handle_fdb_event_to_device()` and
  `__switchdev_handle_port_obj_add()` call only the callback of the port
  itself for a DSA user port.
- `dsa_user_fdb_event()` returns 0 for a port without `dp->bridge`, and
  `dsa_user_host_vlan_add()` returns -EOPNOTSUPP.
- So the other ports of the switch add no host FDB entry and no host VLAN
  for the hosts and the VLANs of that port.
- The switch does not learn the host on the CPU port either: mt7530 sets
  `SA_DIS` on each port, the CPU port included (`mt7530_setup()`,
  `mt7531_setup_common()`), and mxl862xx sets `src_mac_learning_disable`
  on the CPU side of each port (`mxl862xx_setup_virtual_bridge_port()`).

### Why it is left alone

In SmartOS the CPU port is a member of each LAN service VLAN, because the
service interface sits on `br0.<vid>` (for example `br0.4088` for guest),
on the hub and on the satellites. The tests of SDG-13552 passed for that
reason.

### Direction

Treat a port that DSA took out of the offload as foreign towards its
sibling ports in the FDB and the host VLAN paths, as a port of another
switch. The sibling ports then hold a host entry towards the CPU for each
host of the port, and the switch sends the traffic to the host only to the
CPU, without the flood to the other ports.

## A host that roams to a port out of the offload can leave a stale CPU entry

**Status:** Known, not addressed. Found on 2026-11-19 by a code review of
patch 990-09-04, kernel 6.18.60. The case that this entry describes is
not seen on a unit.

### Symptom

A host roams from a foreign port, for example guest WiFi, to a port that
DSA took out of the bridge offload. If the bridge entry of the host on
that port is gone before the port joins the offload again, the switch
sends the traffic to the host to the CPU after the join. The entry is
gone when it ages out, or when a link down of the port flushes it.

The bridge drops that traffic when it comes from another port of the
switch, until it learns the host again from a frame that reaches the CPU.

### Root cause

- At the roam, the bridge sends the event for the new port only to that
  port, and `dsa_user_fdb_event()` drops it, because the port has no
  `dp->bridge`. So the sibling ports keep the static host entry towards
  the CPU.
- At the join, the FDB replay releases that host entry through
  `dsa_user_bridge_host_fdb_release()`, for each bridge entry on the port.
  An entry that is gone is not in the replay.
- The tagger marks the frame from the CPU host entry
  (`dsa_default_offload_fwd_mark()`), and `nbp_switchdev_allowed_egress()`
  refuses the port, because the port has the same hardware domain again.

### Direction

After the join, check each host entry that the sibling ports hold with
`dsa_user_bridge_host_fdb_wanted()`, and delete each entry that it no
longer wants. An entry that aged out is then also deleted.


## A TX forwarding offload reader can see hardware domain 0 during an unoffload

**Status:** Known, not addressed. Found on 2026-11-23 by a code review of
patch 990-09-05, kernel 6.18.60. The hardware of this target cannot reach
it.

### Root cause

- 990-09-05 sets `p->hwdom = 0` in `nbp_switchdev_del()`. The flag
  `BR_TX_FWD_OFFLOAD` clears in the same function.
- `nbp_switchdev_frame_mark_tx_fwd_to_hwdom()` runs without a lock. It
  loads `p->flags`, then `p->hwdom`, and nothing orders the two loads
  against the two stores. A reader can load the flag while it is still
  set and then load hardware domain 0. It then sets bit 0 in
  `fwd_hwdoms`.
- `nbp_switchdev_allowed_egress()` then refuses that frame to each port
  with hardware domain 0, such as a WiFi interface. So a frame that the
  bridge floods during the unoffload can miss those ports.
- The order of the two stores does not close the window.

### Why it is left alone

Only a switch that sets `tx_fwd_offload` in `port_bridge_join()` sets the
flag. In 6.18.60 these are `mv88e6xxx` and the `tag_8021q` users. mt7530,
an8855 and mxl862xx do not, so `br_switchdev_tx_fwd_offload` stays off,
and `nbp_switchdev_can_offload_tx_fwd()` returns before it reads the flag
or the hardware domain.

### Direction

In `nbp_switchdev_frame_mark_tx_fwd_to_hwdom()`, load the hardware domain
once with `READ_ONCE()`, skip the mark for 0, and use that value for
`set_bit()`. The upstream form of 990-09-05 is to carry this guard. Take
it back into this tree as a backport.

## A port that got no hardware domain keeps its bridge offload count

**Status:** Known, not addressed. Found on 2026-11-23 by a code review of
patch 990-09-05, in `net/bridge/br_switchdev.c` of kernel 6.18.60. The net
tree of 2026-11-23 has the same code. Not seen on a unit.

### Root cause

- `nbp_switchdev_add()` sets `p->ppid` and `p->offload_count = 1`, and then
  calls `nbp_switchdev_hwdom_set()`.
- When no hardware domain is free, `nbp_switchdev_hwdom_set()` returns
  `-EBUSY`. `nbp_switchdev_add()` returns that error and keeps
  `offload_count` at 1.
- DSA treats the join as failed (`dsa_port_bridge_join()`, label
  `out_rollback_unbridge`) and does not call
  `switchdev_bridge_port_unoffload()`.
- For a port that joins the bridge directly, the error fails
  `netdev_master_upper_dev_link()`, and `br_add_if()` frees the port. So
  the count does no harm there.
- The count stays on a bridge port that remains: a LAG that is already a
  bridge port, or a port in `dsa_port_change_conduit()`, which ignores the
  error of the join. At the next offload, `nbp_switchdev_add()` sees
  `offload_count` 1, increments it and returns 0. The port is then
  offloaded with hardware domain 0, and its count never returns to 0.
- By inference from `nbp_switchdev_allowed_egress()` of this tree, which
  has `!p->hwdom ||`, the bridge then also forwards in software between
  that port and the other ports of its switch, so flooded frames go out
  twice. In net, which has no such test, the bridge instead refuses the
  frames from that port to each port without offload.

### Why it is left alone

The error needs 63 hardware domains in use in one bridge
(`BR_HWDOM_MAX` is `BITS_PER_LONG`). Before 990-09-05, a port that stopped
the offload and stayed a member could leak its hardware domain, so the
leaks could reach that count. 990-09-05 removes that leak.

### Direction

In `nbp_switchdev_add()`, set `offload_count` only after
`nbp_switchdev_hwdom_set()` succeeds, or reset it on the error path. This
is mainline bridge code, so the fix belongs upstream.
