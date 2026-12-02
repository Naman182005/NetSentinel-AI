import logging
import platform
import time

from core.packet_analyzer import parse_packet

log = logging.getLogger("netsentinel.capture")


class CaptureError(Exception):
    pass


def scapy_available():
    try:
        import scapy.all
        return True
    except Exception:
        return False


def capture_help():
    if platform.system() == "Windows":
        return "Install Npcap from https://npcap.com (tick 'WinPcap API-compatible mode'), then run the terminal as Administrator."
    return "Install scapy and run with root privileges (for example: sudo python app.py)."


def list_interfaces():
    try:
        from scapy.all import conf
    except Exception as e:
        raise CaptureError(f"Scapy is not available: {e}. {capture_help()}")

    interfaces = []
    try:
        for iface in conf.ifaces.values():
            name = getattr(iface, "name", "") or ""
            if not name:
                continue
            interfaces.append({
                "name": name,
                "description": getattr(iface, "description", "") or name,
                "ip": getattr(iface, "ip", "") or "",
                "mac": getattr(iface, "mac", "") or "",
            })
    except Exception as e:
        raise CaptureError(f"Could not read network interfaces: {e}. {capture_help()}")

    if not interfaces:
        raise CaptureError(f"No network interfaces were found. {capture_help()}")
    interfaces.sort(key=lambda i: (i["ip"] in ("", "0.0.0.0"), i["name"]))
    return interfaces


class CaptureEngine:
    def __init__(self, on_record):
        self.on_record = on_record
        self.sniffer = None
        self.paused = False
        self.packets_seen = 0
        self.parse_errors = 0

    def _handle(self, packet):
        if self.paused:
            return
        self.packets_seen += 1
        try:
            record = parse_packet(packet)
        except Exception:
            self.parse_errors += 1
            return
        if record:
            self.on_record(record)

    def start(self, interface, bpf_filter="ip"):
        try:
            from scapy.all import AsyncSniffer
        except Exception as e:
            raise CaptureError(f"Scapy is not available: {e}. {capture_help()}")

        last_error = None
        for flt in ([bpf_filter, None] if bpf_filter else [None]):
            try:
                self.sniffer = AsyncSniffer(iface=interface or None, prn=self._handle, store=False, filter=flt)
                self.sniffer.start()
                time.sleep(0.8)
                error = getattr(self.sniffer, "exception", None)
                if error:
                    raise error
                if not self.sniffer.running:
                    raise CaptureError("capture thread stopped right after starting")
                if flt is None and bpf_filter:
                    log.warning("BPF filter '%s' was rejected, capturing without filter", bpf_filter)
                return
            except PermissionError as e:
                self.sniffer = None
                raise CaptureError(f"Permission denied while opening the interface. {capture_help()}") from e
            except Exception as e:
                last_error = e
                self._safe_stop()
        raise CaptureError(f"Packet capture failed: {last_error}. {capture_help()}")

    def _safe_stop(self):
        if self.sniffer is not None:
            try:
                if self.sniffer.running:
                    self.sniffer.stop()
            except Exception:
                pass
        self.sniffer = None

    def stop(self):
        self._safe_stop()

    def is_alive(self):
        return self.sniffer is not None and bool(getattr(self.sniffer, "running", False))
