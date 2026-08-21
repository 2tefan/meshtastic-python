
"""IP tunnel over Meshtastic with TCP-aware scheduling and adaptive pacing."""

import heapq
import logging
import platform
import threading
import time

from pubsub import pub  # type: ignore[import-untyped]
from pytap2 import TapDevice

from meshtastic import mt_config
from meshtastic.protobuf import mesh_pb2, portnums_pb2
from meshtastic.util import ipstr, readnet_u16


logger = logging.getLogger(__name__)

# Entire IPv4 packet is placed directly in Meshtastic Data.payload.
TUN_MTU = int(mesh_pb2.Constants.DATA_PAYLOAD_LEN) - 16

# Keep the explicit userspace backlog small.
TX_QUEUE_LEN = 2
TX_MAX_AGE_SECONDS = 120.0

# Pacing calibration:
# We experimentally found that 12 s between 200-byte IP packets on LONG_FAST
# avoids the duty-cycle rejection seen with the old 2 s pacer.
PACING_REFERENCE_SECONDS = 12.0
PACING_REFERENCE_IP_BYTES = 200
PACING_ESTIMATED_MESH_OVERHEAD_BYTES = 24

# Don't make tiny control packets arbitrarily fast merely because they're tiny.
PACING_LONG_FAST_MIN_SECONDS = 4.0
PACING_ABSOLUTE_MIN_SECONDS = 0.75
PACING_ABSOLUTE_MAX_SECONDS = 180.0

# Priorities: lower number wins.
PRIORITY_TCP_URGENT = 0   # SYN / RST
PRIORITY_TCP_DATA = 1     # established TCP data
PRIORITY_TCP_FIN = 2      # FIN / FIN+ACK
PRIORITY_ICMP = 3
PRIORITY_UDP = 4
PRIORITY_OTHER = 5

# Standard preset modem parameters: bandwidth kHz, spreading factor,
# coding-rate denominator. Unknown/newer presets can still use the explicit
# bandwidth/SF/CR values reported by the local LoRa config.
PRESET_MODEM_PARAMS = {
    "SHORT_TURBO": (500.0, 7, 5),
    "SHORT_FAST": (250.0, 7, 5),
    "SHORT_SLOW": (250.0, 8, 5),
    "MEDIUM_FAST": (250.0, 9, 5),
    "MEDIUM_SLOW": (250.0, 10, 5),
    "LONG_TURBO": (500.0, 11, 8),
    "LONG_FAST": (250.0, 11, 5),
    "LONG_MODERATE": (125.0, 11, 8),
    "LONG_SLOW": (125.0, 12, 8),
}

SPECIAL_BANDWIDTHS_KHZ = {
    31: 31.25,
    62: 62.5,
    200: 203.125,
    400: 406.25,
    800: 812.5,
    1600: 1625.0,
}


def _nominal_lora_bitrate_bps(bandwidth_khz, spread_factor, coding_rate_denominator):
    """Return the nominal LoRa bit rate for BW/SF/CR."""
    if bandwidth_khz <= 0:
        return 0.0
    if not 5 <= spread_factor <= 12:
        return 0.0
    if not 5 <= coding_rate_denominator <= 8:
        return 0.0

    bandwidth_hz = bandwidth_khz * 1000.0
    symbol_rate = bandwidth_hz / float(1 << spread_factor)
    return (
        spread_factor
        * symbol_rate
        * (4.0 / coding_rate_denominator)
    )


LONG_FAST_BPS = _nominal_lora_bitrate_bps(250.0, 11, 5)


def onTunnelReceive(packet, interface):  # pylint: disable=W0613
    """Callback for received tunneled messages from mesh."""
    tunnelInstance = mt_config.tunnelInstance
    if tunnelInstance is not None:
        tunnelInstance.onReceive(packet)


class Tunnel:
    """A TUN-based IP tunnel over Meshtastic."""

    class TunnelError(Exception):
        """General tunnel error."""

        def __init__(self, message):
            self.message = message
            super().__init__(self.message)

    def __init__(
        self,
        iface,
        subnet: str = "10.115",
        netmask: str = "255.255.0.0",
    ) -> None:
        if not iface:
            raise Tunnel.TunnelError("Tunnel() must have a interface")
        if not subnet:
            raise Tunnel.TunnelError("Tunnel() must have a subnet")
        if not netmask:
            raise Tunnel.TunnelError("Tunnel() must have a netmask")
        if platform.system() != "Linux":
            raise Tunnel.TunnelError(
                "Tunnel() can only be instantiated on a Linux system"
            )

        self.iface = iface
        self.subnetPrefix = subnet

        subnetParts = subnet.split(".")
        if len(subnetParts) != 2:
            raise Tunnel.TunnelError(
                "Tunnel subnet must contain two octets, e.g. '10.115'"
            )

        try:
            octet0 = int(subnetParts[0])
            octet1 = int(subnetParts[1])
            if not (
                0 <= octet0 <= 255
                and 0 <= octet1 <= 255
            ):
                raise ValueError()
            self._subnetOctets = bytes((octet0, octet1))
        except (TypeError, ValueError):
            raise Tunnel.TunnelError(
                f"Invalid tunnel subnet: {subnet}"
            ) from None

        mt_config.tunnelInstance = self

        self._txCond = threading.Condition()

        # heapq entries:
        # (priority, sequence, enqueue_time, dest_addr, packet)
        self._dataQueue = []

        # flow -> (sequence, enqueue_time, dest_addr, packet)
        self._pendingAcks = {}

        self._txSequence = 0
        self._nextMeshSend = 0.0
        self._stopping = threading.Event()

        self._lastRadioProfileSignature = None
        self._loraConfigRequestAttempted = False

        self.udpBlacklist = {
            1900,   # SSDP
            5353,   # mDNS
            9001,   # Yggdrasil multicast discovery
            64512,  # cjdns beacon
        }

        self.tcpBlacklist = {
            5900,  # VNC
        }

        self.protocolBlacklist = {
            0x02,  # IGMP
            0x80,
        }

        self.LOG_TRACE = 5

        logger.info("Starting IP to mesh tunnel. Mesh members:")

        pub.subscribe(
            onTunnelReceive,
            "meshtastic.receive.data.IP_TUNNEL_APP",
        )

        myAddr = self._nodeNumToIp(
            self.iface.myInfo.my_node_num
        )

        if self.iface.nodes:
            for node in self.iface.nodes.values():
                try:
                    nodeId = node["user"]["id"]
                    nodeNum = node["num"]
                except (KeyError, TypeError):
                    continue

                logger.info(
                    "Node %s has IP address %s",
                    nodeId,
                    self._nodeNumToIp(nodeNum),
                )

        self._requestLoRaConfigIfMissing()
        self._currentRadioProfile(logChanges=True)

        logger.info(
            "Creating TUN device with MTU=%d "
            "(Meshtastic DATA_PAYLOAD_LEN)",
            TUN_MTU,
        )

        self.tun = None

        if self.iface.noProto:
            logger.warning(
                "Not creating TapDevice because noProto is enabled"
            )
        else:
            self.tun = TapDevice(name="mesh")
            self.tun.up()
            self.tun.ifconfig(
                address=myAddr,
                netmask=netmask,
                mtu=TUN_MTU,
            )

        self._rxThread = None
        self._txThread = None

        if self.iface.noProto:
            logger.warning(
                "Not starting TUN reader because noProto is enabled"
            )
        else:
            logger.info(
                "Starting adaptive best-effort mesh tunnel: "
                "mtu=%d data_queue=%d max_age=%.1fs "
                "wantAck=False adaptive_pacing=enabled",
                TUN_MTU,
                TX_QUEUE_LEN,
                TX_MAX_AGE_SECONDS,
            )

            self._rxThread = threading.Thread(
                target=self.__tunReader,
                daemon=True,
                name="meshtastic-tun-reader",
            )
            self._rxThread.start()

            self._txThread = threading.Thread(
                target=self.__meshSender,
                daemon=True,
                name="meshtastic-tun-sender",
            )
            self._txThread.start()

    # ------------------------------------------------------------------
    # Radio config / pacing
    # ------------------------------------------------------------------

    def _requestLoRaConfigIfMissing(self):
        """
        Ask the local radio for LoRa config if the interface doesn't have it.

        This is best-effort. Startup normally already populated localConfig;
        if not, pacing falls back conservatively until the config arrives.
        """
        if self._loraConfigRequestAttempted:
            return

        self._loraConfigRequestAttempted = True

        try:
            node = self.iface.localNode
            localConfig = node.localConfig

            try:
                haveLora = localConfig.HasField("lora")
            except (ValueError, AttributeError):
                haveLora = bool(
                    getattr(localConfig, "lora", None)
                    and localConfig.lora.ListFields()
                )

            if haveLora:
                return

            field = localConfig.DESCRIPTOR.fields_by_name.get("lora")
            if field is not None:
                logger.info(
                    "Local LoRa config not populated yet; requesting it"
                )
                node.requestConfig(field)

        except Exception:
            logger.exception(
                "Could not request local LoRa config; "
                "using conservative LONG_FAST pacing fallback"
            )

    @staticmethod
    def _enumName(message, fieldName, value, fallback):
        """Resolve a protobuf enum value through its descriptor."""
        try:
            field = message.DESCRIPTOR.fields_by_name[fieldName]
            enumValue = field.enum_type.values_by_number.get(int(value))
            if enumValue is not None:
                return enumValue.name
        except Exception:
            pass
        return fallback

    @staticmethod
    def _normalizeBandwidthKHz(rawBandwidth):
        """Convert Meshtastic's special bandwidth encodings to kHz."""
        try:
            raw = int(rawBandwidth)
        except (TypeError, ValueError):
            return 0.0

        if raw in SPECIAL_BANDWIDTHS_KHZ:
            return SPECIAL_BANDWIDTHS_KHZ[raw]

        if raw <= 0:
            return 0.0

        return float(raw)

    def _currentRadioProfile(self, logChanges=False):
        """
        Return the currently configured local LoRa modem profile.

        The local config is read every time, so if the interface receives a
        new LoRa config this pacer adapts automatically without restarting the
        tunnel.

        Returns a dict containing:
            label, preset, region, bandwidth_khz, sf, cr, bps, source
        """
        fallback = {
            "label": "LONG_FAST/fallback",
            "preset": "LONG_FAST",
            "region": "UNKNOWN",
            "bandwidth_khz": 250.0,
            "sf": 11,
            "cr": 5,
            "bps": LONG_FAST_BPS,
            "source": "fallback",
        }

        try:
            node = self.iface.localNode
            localConfig = node.localConfig
            lora = localConfig.lora

            regionName = self._enumName(
                lora,
                "region",
                getattr(lora, "region", 0),
                "UNKNOWN",
            )

            presetName = self._enumName(
                lora,
                "modem_preset",
                getattr(lora, "modem_preset", 0),
                "LONG_FAST",
            )

            usePreset = bool(
                getattr(lora, "use_preset", False)
            )

            reportedBw = self._normalizeBandwidthKHz(
                getattr(lora, "bandwidth", 0)
            )
            reportedSf = int(
                getattr(lora, "spread_factor", 0) or 0
            )
            reportedCr = int(
                getattr(lora, "coding_rate", 0) or 0
            )

            source = None
            label = None

            if usePreset and presetName in PRESET_MODEM_PARAMS:
                bw, sf, cr = PRESET_MODEM_PARAMS[presetName]
                source = "preset"
                label = presetName

            elif (
                reportedBw > 0
                and 5 <= reportedSf <= 12
                and 5 <= reportedCr <= 8
            ):
                # Handles custom modem settings and also newer/unknown presets
                # when firmware reports the effective BW/SF/CR values.
                bw = reportedBw
                sf = reportedSf
                cr = reportedCr
                source = (
                    "reported-preset"
                    if usePreset
                    else "custom"
                )
                label = (
                    f"{presetName}/reported"
                    if usePreset
                    else "CUSTOM"
                )

            else:
                profile = fallback.copy()
                profile["region"] = regionName
                profile["preset"] = presetName
                profile["label"] = f"{presetName}/fallback"
                self._logRadioProfileIfChanged(
                    profile,
                    logChanges,
                )
                return profile

            bps = _nominal_lora_bitrate_bps(
                bw,
                sf,
                cr,
            )

            if bps <= 0:
                profile = fallback.copy()
                profile["region"] = regionName
                profile["preset"] = presetName
                profile["label"] = f"{presetName}/fallback"
                self._logRadioProfileIfChanged(
                    profile,
                    logChanges,
                )
                return profile

            profile = {
                "label": label,
                "preset": presetName,
                "region": regionName,
                "bandwidth_khz": bw,
                "sf": sf,
                "cr": cr,
                "bps": bps,
                "source": source,
            }

            self._logRadioProfileIfChanged(
                profile,
                logChanges,
            )
            return profile

        except Exception:
            logger.exception(
                "Could not inspect local LoRa config; "
                "using LONG_FAST pacing fallback"
            )
            self._logRadioProfileIfChanged(
                fallback,
                logChanges,
            )
            return fallback

    def _logRadioProfileIfChanged(self, profile, force=False):
        """Log the effective pacing profile when it changes."""
        signature = (
            profile["label"],
            profile["region"],
            round(profile["bandwidth_khz"], 4),
            profile["sf"],
            profile["cr"],
            round(profile["bps"], 2),
            profile["source"],
        )

        if (
            force
            or signature != self._lastRadioProfileSignature
        ):
            self._lastRadioProfileSignature = signature

            logger.info(
                "Adaptive mesh pacing profile: "
                "region=%s preset=%s source=%s "
                "BW=%.3fkHz SF=%d CR=4/%d "
                "nominal_rate=%.3fkbps",
                profile["region"],
                profile["label"],
                profile["source"],
                profile["bandwidth_khz"],
                profile["sf"],
                profile["cr"],
                profile["bps"] / 1000.0,
            )

    def _pacingSecondsForPacket(self, p):
        """
        Compute the post-send quiet period.

        Calibration point:
            LONG_FAST, 200-byte IP packet -> 12 seconds.

        Scale by:
          * approximate bytes that consume RF airtime, and
          * inverse nominal LoRa bit rate.

        This preserves the tested LongFast airtime budget while allowing
        faster presets to transmit proportionally more often.
        """
        profile = self._currentRadioProfile()

        packetCost = (
            len(p)
            + PACING_ESTIMATED_MESH_OVERHEAD_BYTES
        )
        referenceCost = (
            PACING_REFERENCE_IP_BYTES
            + PACING_ESTIMATED_MESH_OVERHEAD_BYTES
        )

        sizeScale = packetCost / float(referenceCost)
        rateScale = LONG_FAST_BPS / profile["bps"]

        interval = (
            PACING_REFERENCE_SECONDS
            * sizeScale
            * rateScale
        )

        # Preserve a conservative floor for short packets. That floor itself
        # scales with the active modem rate.
        profileFloor = (
            PACING_LONG_FAST_MIN_SECONDS
            * rateScale
        )

        interval = max(
            interval,
            profileFloor,
            PACING_ABSOLUTE_MIN_SECONDS,
        )

        interval = min(
            interval,
            PACING_ABSOLUTE_MAX_SECONDS,
        )

        return interval, profile

    # ------------------------------------------------------------------
    # RX filtering / packet parsing
    # ------------------------------------------------------------------

    def onReceive(self, packet):
        """Handle an IP packet received from the mesh."""
        try:
            p = packet["decoded"]["payload"]
        except (KeyError, TypeError):
            logger.warning(
                "Received malformed IP tunnel packet"
            )
            return

        if packet.get("from") == self.iface.myInfo.my_node_num:
            logger.debug("Ignoring message we sent")
            return

        logger.debug(
            "Received mesh tunnel message len=%d",
            len(p),
        )

        if self.iface.noProto:
            return

        if not self._shouldFilterPacket(p):
            self.tun.write(p)

    def _shouldFilterPacket(self, p):
        """Return True if an IP packet should not enter the tunnel."""
        if len(p) < 20:
            logger.warning(
                "Ignoring malformed/short IP packet len=%d",
                len(p),
            )
            return True

        version = p[0] >> 4

        if version != 4:
            logger.debug(
                "Ignoring non-IPv4 packet version=%d",
                version,
            )
            return True

        protocol = p[9]
        srcaddr = p[12:16]
        destAddr = p[16:20]
        ipHeaderLen = (p[0] & 0x0F) * 4

        if (
            ipHeaderLen < 20
            or len(p) < ipHeaderLen
        ):
            logger.warning(
                "Ignoring malformed IPv4 header "
                "ihl=%d packetlen=%d",
                ipHeaderLen,
                len(p),
            )
            return True

        if protocol in self.protocolBlacklist:
            logger.log(
                self.LOG_TRACE,
                "Ignoring blacklisted protocol 0x%02x",
                protocol,
            )
            return True

        if protocol == 0x01:  # ICMP
            if len(p) < ipHeaderLen + 4:
                logger.warning(
                    "Ignoring truncated ICMP packet"
                )
                return True

            logger.debug(
                "forwarding ICMP src=%s dest=%s",
                ipstr(srcaddr),
                ipstr(destAddr),
            )
            return False

        if protocol == 0x11:  # UDP
            if len(p) < ipHeaderLen + 8:
                logger.warning(
                    "Ignoring truncated UDP packet"
                )
                return True

            srcport = readnet_u16(p, ipHeaderLen)
            destport = readnet_u16(
                p,
                ipHeaderLen + 2,
            )

            if destport in self.udpBlacklist:
                logger.log(
                    self.LOG_TRACE,
                    "Ignoring blacklisted UDP port %d",
                    destport,
                )
                return True

            logger.debug(
                "forwarding udp srcport=%d destport=%d",
                srcport,
                destport,
            )
            return False

        if protocol == 0x06:  # TCP
            if len(p) < ipHeaderLen + 20:
                logger.warning(
                    "Ignoring truncated TCP packet"
                )
                return True

            srcport = readnet_u16(p, ipHeaderLen)
            destport = readnet_u16(
                p,
                ipHeaderLen + 2,
            )

            if destport in self.tcpBlacklist:
                logger.log(
                    self.LOG_TRACE,
                    "Ignoring blacklisted TCP port %d",
                    destport,
                )
                return True

            logger.debug(
                "forwarding tcp srcport=%d destport=%d",
                srcport,
                destport,
            )
            return False

        logger.warning(
            "forwarding unexpected protocol 0x%02x "
            "src=%s dest=%s",
            protocol,
            ipstr(srcaddr),
            ipstr(destAddr),
        )
        return False

    def _tcpInfo(self, p):
        """Parse TCP fields needed by the scheduler."""
        if len(p) < 20:
            return None
        if (p[0] >> 4) != 4:
            return None
        if p[9] != 0x06:
            return None

        ipHeaderLen = (
            p[0] & 0x0F
        ) * 4

        if (
            ipHeaderLen < 20
            or len(p) < ipHeaderLen + 20
        ):
            return None

        tcpOffset = ipHeaderLen
        tcpHeaderLen = (
            (
                p[tcpOffset + 12]
                >> 4
            )
            & 0x0F
        ) * 4

        if (
            tcpHeaderLen < 20
            or len(p) < tcpOffset + tcpHeaderLen
        ):
            return None

        totalLen = (
            (p[2] << 8)
            | p[3]
        )

        if totalLen < ipHeaderLen + tcpHeaderLen:
            return None
        if totalLen > len(p):
            return None

        payloadLen = (
            totalLen
            - ipHeaderLen
            - tcpHeaderLen
        )

        srcAddr = bytes(p[12:16])
        destAddr = bytes(p[16:20])

        srcPort = readnet_u16(
            p,
            tcpOffset,
        )
        destPort = readnet_u16(
            p,
            tcpOffset + 2,
        )

        seqNumber = int.from_bytes(
            p[
                tcpOffset + 4:
                tcpOffset + 8
            ],
            byteorder="big",
        )
        ackNumber = int.from_bytes(
            p[
                tcpOffset + 8:
                tcpOffset + 12
            ],
            byteorder="big",
        )

        flags = p[tcpOffset + 13]

        return {
            "flow": (
                srcAddr,
                srcPort,
                destAddr,
                destPort,
            ),
            "flags": flags,
            "seq": seqNumber,
            "ack": ackNumber,
            "payload_len": payloadLen,
            "ip_header_len": ipHeaderLen,
            "tcp_header_len": tcpHeaderLen,
            "tcp_offset": tcpOffset,
            "total_len": totalLen,
        }

    def _tcpHasSackBlocks(self, p):
        """Return True if the TCP packet contains a SACK option."""
        info = self._tcpInfo(p)
        if info is None:
            return False

        tcpOffset = info["tcp_offset"]
        tcpHeaderLen = info["tcp_header_len"]

        optionStart = tcpOffset + 20
        optionEnd = tcpOffset + tcpHeaderLen

        i = optionStart

        while i < optionEnd:
            kind = p[i]

            if kind == 0:  # EOL
                break

            if kind == 1:  # NOP
                i += 1
                continue

            if i + 1 >= optionEnd:
                break

            length = p[i + 1]

            if length < 2:
                break

            if i + length > optionEnd:
                break

            if kind == 5 and length >= 10:
                return True

            i += length

        return False

    def _isPureTcpAck(self, p):
        """Return True for an ACK-only TCP packet."""
        info = self._tcpInfo(p)
        if info is None:
            return False

        flags = info["flags"]

        return (
            bool(flags & 0x10)
            and not bool(flags & 0x02)
            and not bool(flags & 0x01)
            and not bool(flags & 0x04)
            and info["payload_len"] == 0
        )

    def _packetPriority(self, p):
        """Return scheduler priority for non-pure-ACK traffic."""
        if len(p) < 20:
            return PRIORITY_OTHER

        protocol = p[9]

        if protocol == 0x06:
            info = self._tcpInfo(p)

            if info is None:
                return PRIORITY_OTHER

            flags = info["flags"]

            if (
                flags & 0x02  # SYN
                or flags & 0x04  # RST
            ):
                return PRIORITY_TCP_URGENT

            if flags & 0x01:  # FIN
                return PRIORITY_TCP_FIN

            return PRIORITY_TCP_DATA

        if protocol == 0x01:
            return PRIORITY_ICMP

        if protocol == 0x11:
            return PRIORITY_UDP

        return PRIORITY_OTHER

    def _packetDescription(self, p):
        """Return compact packet description for logging."""
        if len(p) < 20:
            return "short-ip"

        protocol = p[9]

        if protocol != 0x06:
            if protocol == 0x01:
                return "ICMP"
            if protocol == 0x11:
                return "UDP"
            return f"proto={protocol}"

        info = self._tcpInfo(p)

        if info is None:
            return "malformed-TCP"

        srcport = info["flow"][1]
        destport = info["flow"][3]
        flags = info["flags"]

        names = []

        if flags & 0x02:
            names.append("SYN")
        if flags & 0x10:
            names.append("ACK")
        if flags & 0x01:
            names.append("FIN")
        if flags & 0x04:
            names.append("RST")
        if flags & 0x08:
            names.append("PSH")

        suffix = ""

        if self._tcpHasSackBlocks(p):
            suffix = " SACK"

        return (
            f"TCP {srcport}->{destport} "
            f"flags={'+'.join(names) or '-'} "
            f"seq={info['seq']} "
            f"ack={info['ack']} "
            f"payload={info['payload_len']}"
            f"{suffix}"
        )

    # ------------------------------------------------------------------
    # Queue / ACK scheduling
    # ------------------------------------------------------------------

    def _nextTxSequenceLocked(self):
        """Return scheduler sequence number. Caller holds _txCond."""
        self._txSequence += 1
        return self._txSequence

    @staticmethod
    def _seq32GreaterOrEqual(a, b):
        """Compare TCP 32-bit sequence/ACK numbers."""
        return (
            ((a - b) & 0xFFFFFFFF)
            < 0x80000000
        )

    def _tcpDataIdentity(self, p):
        """
        Identity for deduplicating UNSENT TCP retransmissions.

        Only packets still in _dataQueue are eligible.
        """
        info = self._tcpInfo(p)

        if info is None:
            return None

        if info["payload_len"] <= 0:
            return None

        flags = info["flags"]

        sequenceFlags = (
            flags
            & (
                0x02  # SYN
                | 0x01  # FIN
            )
        )

        return (
            info["flow"],
            info["seq"],
            info["payload_len"],
            sequenceFlags,
        )

    def _replaceQueuedTcpRetransmissionLocked(
        self,
        destAddr,
        p,
    ):
        """
        Replace equivalent TCP data still UNSENT in _dataQueue.

        Once a packet is popped for transmission it is no longer considered,
        so later retransmissions required after radio loss remain intact.
        """
        newIdentity = self._tcpDataIdentity(p)

        if newIdentity is None:
            return False

        for index, entry in enumerate(
            self._dataQueue
        ):
            (
                oldPriority,
                oldSequence,
                oldEnqueueTime,
                _oldDestAddr,
                oldPacket,
            ) = entry

            if (
                self._tcpDataIdentity(oldPacket)
                != newIdentity
            ):
                continue

            self._dataQueue[index] = (
                oldPriority,
                oldSequence,
                oldEnqueueTime,
                destAddr,
                p,
            )

            heapq.heapify(self._dataQueue)

            logger.debug(
                "Replaced UNSENT queued TCP retransmission "
                "instead of consuming another slot: "
                "old=%s new=%s age=%.3fs dataq=%d/%d",
                self._packetDescription(oldPacket),
                self._packetDescription(p),
                time.monotonic() - oldEnqueueTime,
                len(self._dataQueue),
                TX_QUEUE_LEN,
            )

            self._suppressPendingAckCoveredByLocked(p)
            self._txCond.notify_all()
            return True

        return False

    def _evictLowerPriorityLocked(
        self,
        incomingPriority,
        incomingPacket,
    ):
        """
        Make room for strictly higher-priority traffic.

        Among the worst queued priority, evict the newest packet.
        Equal-priority traffic never evicts.
        """
        if len(self._dataQueue) < TX_QUEUE_LEN:
            return False

        if not self._dataQueue:
            return False

        worstPriority = max(
            entry[0]
            for entry in self._dataQueue
        )

        if incomingPriority >= worstPriority:
            return False

        candidates = [
            index
            for index, entry in enumerate(self._dataQueue)
            if entry[0] == worstPriority
        ]

        if not candidates:
            return False

        victimIndex = max(
            candidates,
            key=lambda index: self._dataQueue[index][1],
        )

        victim = self._dataQueue[victimIndex]

        (
            victimPriority,
            _victimSequence,
            victimEnqueueTime,
            _victimDestAddr,
            victimPacket,
        ) = victim

        last = self._dataQueue.pop()

        if victimIndex < len(self._dataQueue):
            self._dataQueue[victimIndex] = last
            heapq.heapify(self._dataQueue)

        logger.warning(
            "Evicting lower-priority UNSENT packet "
            "to admit higher-priority traffic: "
            "victim_priority=%d victim_age=%.3fs victim=%s "
            "incoming_priority=%d incoming=%s "
            "dataq=%d/%d",
            victimPriority,
            time.monotonic() - victimEnqueueTime,
            self._packetDescription(victimPacket),
            incomingPriority,
            self._packetDescription(incomingPacket),
            len(self._dataQueue),
            TX_QUEUE_LEN,
        )

        self._txCond.notify_all()
        return True

    def _packetCoversPureAck(
        self,
        carrier,
        pureAck,
    ):
        """Return True if carrier makes pureAck unnecessary."""
        carrierInfo = self._tcpInfo(carrier)
        ackInfo = self._tcpInfo(pureAck)

        if (
            carrierInfo is None
            or ackInfo is None
        ):
            return False

        if carrierInfo["flow"] != ackInfo["flow"]:
            return False

        if not (carrierInfo["flags"] & 0x10):
            return False

        carrierAck = carrierInfo["ack"]
        pureAckNumber = ackInfo["ack"]

        if carrierAck != pureAckNumber:
            return self._seq32GreaterOrEqual(
                carrierAck,
                pureAckNumber,
            )

        # Same cumulative ACK: preserve useful SACK state if carrier lacks it.
        if (
            self._tcpHasSackBlocks(pureAck)
            and not self._tcpHasSackBlocks(carrier)
        ):
            return False

        return True

    def _queuedPacketAlreadyCoversAckLocked(
        self,
        ackPacket,
    ):
        """Return True if queued traffic already carries this ACK."""
        for entry in self._dataQueue:
            queuedPacket = entry[4]

            if self._packetCoversPureAck(
                queuedPacket,
                ackPacket,
            ):
                return True

        return False

    def _suppressPendingAckCoveredByLocked(
        self,
        carrierPacket,
    ):
        """Remove pending standalone ACK if carrier makes it redundant."""
        carrierInfo = self._tcpInfo(carrierPacket)

        if carrierInfo is None:
            return

        if not (carrierInfo["flags"] & 0x10):
            return

        flow = carrierInfo["flow"]
        pending = self._pendingAcks.get(flow)

        if pending is None:
            return

        pendingPacket = pending[3]

        if not self._packetCoversPureAck(
            carrierPacket,
            pendingPacket,
        ):
            return

        logger.debug(
            "Queued packet supersedes pending pure ACK: "
            "carrier=%s pending=%s",
            self._packetDescription(carrierPacket),
            self._packetDescription(pendingPacket),
        )

        del self._pendingAcks[flow]

    def _storePendingAck(
        self,
        destAddr,
        p,
    ):
        """Store/replace one pure ACK per directional TCP flow."""
        info = self._tcpInfo(p)

        if info is None:
            return

        flow = info["flow"]

        with self._txCond:
            if self._queuedPacketAlreadyCoversAckLocked(p):
                logger.debug(
                    "Suppressing pure TCP ACK because "
                    "queued packet already carries it: %s",
                    self._packetDescription(p),
                )
                return

            sequence = self._nextTxSequenceLocked()
            enqueueTime = time.monotonic()

            old = self._pendingAcks.get(flow)

            self._pendingAcks[flow] = (
                sequence,
                enqueueTime,
                destAddr,
                p,
            )

            if old is None:
                logger.debug(
                    "Stored pending pure TCP ACK "
                    "pending_acks=%d %s",
                    len(self._pendingAcks),
                    self._packetDescription(p),
                )
            else:
                logger.debug(
                    "Replaced pending pure TCP ACK "
                    "pending_acks=%d old=%s new=%s",
                    len(self._pendingAcks),
                    self._packetDescription(old[3]),
                    self._packetDescription(p),
                )

            self._txCond.notify_all()

    def _enqueueDataPacket(
        self,
        priority,
        destAddr,
        p,
    ):
        """Add non-pure-ACK traffic to the bounded priority queue."""
        with self._txCond:
            if self._replaceQueuedTcpRetransmissionLocked(
                destAddr,
                p,
            ):
                return True

            self._evictLowerPriorityLocked(
                priority,
                p,
            )

            while (
                len(self._dataQueue) >= TX_QUEUE_LEN
                and not self._stopping.is_set()
            ):
                logger.debug(
                    "Tunnel DATA queue full "
                    "(%d/%d); applying backpressure "
                    "incoming_priority=%d incoming=%s",
                    len(self._dataQueue),
                    TX_QUEUE_LEN,
                    priority,
                    self._packetDescription(p),
                )

                self._txCond.wait(timeout=1.0)

                if self._stopping.is_set():
                    return False

                if self._replaceQueuedTcpRetransmissionLocked(
                    destAddr,
                    p,
                ):
                    return True

                self._evictLowerPriorityLocked(
                    priority,
                    p,
                )

            if self._stopping.is_set():
                return False

            sequence = self._nextTxSequenceLocked()
            enqueueTime = time.monotonic()

            self._suppressPendingAckCoveredByLocked(p)

            heapq.heappush(
                self._dataQueue,
                (
                    priority,
                    sequence,
                    enqueueTime,
                    destAddr,
                    p,
                ),
            )

            logger.debug(
                "Queued DATA/CONTROL "
                "priority=%d len=%d dest=%s "
                "dataq=%d/%d pending_acks=%d %s",
                priority,
                len(p),
                ipstr(destAddr),
                len(self._dataQueue),
                TX_QUEUE_LEN,
                len(self._pendingAcks),
                self._packetDescription(p),
            )

            self._txCond.notify_all()
            return True

    def _popOldestPendingAckLocked(self):
        """Remove oldest pending ACK among flows."""
        if not self._pendingAcks:
            return None

        flow, entry = min(
            self._pendingAcks.items(),
            key=lambda item: item[1][0],
        )

        del self._pendingAcks[flow]
        return entry

    def _isMeshDestination(self, destAddr):
        """Return True for an address in this tunnel's /16."""
        return (
            len(destAddr) == 4
            and destAddr[:2] == self._subnetOctets
        )

    # ------------------------------------------------------------------
    # Meshtastic TX
    # ------------------------------------------------------------------

    def _sendPacketBestEffort(
        self,
        destAddr,
        p,
    ):
        """
        Submit one IP packet to Meshtastic without mesh-level reliability.

        Returns:
            (success, attempted)
        """
        nodeId = self._ipToNodeId(destAddr)

        if nodeId is None:
            logger.warning(
                "Dropping packet because no node found "
                "for destIP=%s",
                ipstr(destAddr),
            )
            return False, False

        logger.debug(
            "MESH BEST-EFFORT SEND "
            "dest=%s node=%s len=%d %s",
            ipstr(destAddr),
            nodeId,
            len(p),
            self._packetDescription(p),
        )

        try:
            self.iface.sendData(
                p,
                nodeId,
                portnums_pb2.IP_TUNNEL_APP,
                wantAck=False,
            )
        except Exception:
            logger.exception(
                "Meshtastic sendData failed for %s",
                self._packetDescription(p),
            )
            return False, True

        return True, True

    def sendPacket(
        self,
        destAddr,
        p,
    ):
        """Compatibility wrapper for direct sending."""
        success, _attempted = self._sendPacketBestEffort(
            destAddr,
            p,
        )
        return success

    # ------------------------------------------------------------------
    # Threads
    # ------------------------------------------------------------------

    def __tunReader(self):
        """Read Linux TUN packets and feed the scheduler."""
        tap = self.tun

        logger.info(
            "TUN reader running: "
            "mtu=%d data_queue=%d "
            "pure_ACKs=separate/coalesced "
            "TCP_unsent_dedupe=enabled "
            "priority_eviction=enabled",
            TUN_MTU,
            TX_QUEUE_LEN,
        )

        while not self._stopping.is_set():
            try:
                p = tap.read()
            except Exception:
                if self._stopping.is_set():
                    break

                logger.exception(
                    "Error reading TUN interface"
                )
                continue

            if not p:
                continue

            if len(p) < 20:
                logger.warning(
                    "Dropping short TUN packet len=%d",
                    len(p),
                )
                continue

            if len(p) > TUN_MTU:
                logger.warning(
                    "Dropping oversized TUN packet "
                    "len=%d mtu=%d",
                    len(p),
                    TUN_MTU,
                )
                continue

            if (p[0] >> 4) != 4:
                logger.debug(
                    "Dropping non-IPv4 TUN packet"
                )
                continue

            destAddr = bytes(p[16:20])

            if not self._isMeshDestination(destAddr):
                logger.debug(
                    "Dropping non-mesh destination "
                    "before scheduler: %s",
                    ipstr(destAddr),
                )
                continue

            if self._shouldFilterPacket(p):
                continue

            if self._isPureTcpAck(p):
                self._storePendingAck(
                    destAddr,
                    p,
                )
                continue

            priority = self._packetPriority(p)

            if not self._enqueueDataPacket(
                priority,
                destAddr,
                p,
            ):
                break

    def __meshSender(self):
        """
        Priority scheduler.

        Actual order:
            SYN/RST -> TCP data -> FIN -> ICMP -> UDP -> other
            pure ACK only when the data queue is empty

        Pacing is selected after each actual Meshtastic submission from the
        packet size and current local LoRa modem settings.
        """
        logger.info(
            "Mesh sender running: "
            "wantAck=False adaptive_pacing=enabled "
            "data_queue=%d ACK=separate/lowest "
            "TCP_unsent_dedupe=enabled "
            "priority_eviction=enabled",
            TX_QUEUE_LEN,
        )

        while not self._stopping.is_set():
            selected = None
            selectedType = None

            with self._txCond:
                while not self._stopping.is_set():
                    haveData = bool(self._dataQueue)
                    haveAck = bool(self._pendingAcks)

                    if not (haveData or haveAck):
                        self._txCond.wait(timeout=1.0)
                        continue

                    now = time.monotonic()
                    delay = self._nextMeshSend - now

                    if delay > 0:
                        logger.debug(
                            "Next mesh TX slot in %.3fs "
                            "dataq=%d/%d pending_acks=%d",
                            delay,
                            len(self._dataQueue),
                            TX_QUEUE_LEN,
                            len(self._pendingAcks),
                        )

                        self._txCond.wait(timeout=delay)
                        continue

                    if self._dataQueue:
                        (
                            priority,
                            _sequence,
                            enqueueTime,
                            destAddr,
                            p,
                        ) = heapq.heappop(
                            self._dataQueue
                        )

                        selected = (
                            enqueueTime,
                            destAddr,
                            p,
                        )
                        selectedType = (
                            f"DATA priority={priority}"
                        )

                        self._txCond.notify_all()

                    else:
                        ackEntry = (
                            self._popOldestPendingAckLocked()
                        )

                        if ackEntry is None:
                            continue

                        (
                            _sequence,
                            enqueueTime,
                            destAddr,
                            p,
                        ) = ackEntry

                        selected = (
                            enqueueTime,
                            destAddr,
                            p,
                        )
                        selectedType = "PURE-ACK"

                    break

            if self._stopping.is_set():
                break

            if selected is None:
                continue

            (
                enqueueTime,
                destAddr,
                p,
            ) = selected

            age = time.monotonic() - enqueueTime

            if age > TX_MAX_AGE_SECONDS:
                logger.warning(
                    "Dropping stale scheduled packet "
                    "type=%s age=%.1fs %s",
                    selectedType,
                    age,
                    self._packetDescription(p),
                )
                continue

            logger.debug(
                "TX scheduler selected %s "
                "age=%.3fs %s",
                selectedType,
                age,
                self._packetDescription(p),
            )

            success, attempted = (
                self._sendPacketBestEffort(
                    destAddr,
                    p,
                )
            )

            if attempted:
                interval, profile = (
                    self._pacingSecondsForPacket(p)
                )

                with self._txCond:
                    self._nextMeshSend = (
                        time.monotonic()
                        + interval
                    )

                    logger.debug(
                        "Adaptive pacing after TX: "
                        "packet_len=%d interval=%.3fs "
                        "profile=%s region=%s "
                        "rate=%.3fkbps",
                        len(p),
                        interval,
                        profile["label"],
                        profile["region"],
                        profile["bps"] / 1000.0,
                    )

                    self._txCond.notify_all()

            if not success:
                logger.debug(
                    "Best-effort tunnel send failed/dropped: %s",
                    self._packetDescription(p),
                )

    # ------------------------------------------------------------------
    # Address mapping / shutdown
    # ------------------------------------------------------------------

    def _ipToNodeId(self, ipAddr):
        """Convert tunnel IPv4 destination into Meshtastic node ID."""
        if len(ipAddr) != 4:
            return None

        ipBits = (
            ipAddr[2] * 256
            + ipAddr[3]
        )

        if ipBits == 0xFFFF:
            return "^all"

        for node in self.iface.nodes.values():
            try:
                nodeNum = node["num"] & 0xFFFF
                nodeId = node["user"]["id"]
            except (KeyError, TypeError):
                continue

            if nodeNum == ipBits:
                return nodeId

        return None

    def _nodeNumToIp(self, nodeNum):
        """Convert Meshtastic node number into tunnel IPv4 address."""
        return (
            f"{self.subnetPrefix}."
            f"{(nodeNum >> 8) & 0xff}."
            f"{nodeNum & 0xff}"
        )

    def close(self):
        """Close the tunnel."""
        logger.debug("Closing tunnel")

        self._stopping.set()

        with self._txCond:
            self._txCond.notify_all()

        if self.tun is not None:
            try:
                self.tun.close()
            except Exception:
                logger.exception(
                    "Error closing TUN device"
                )
