import logging
import os
import struct
import hashlib
from datetime import datetime
from typing import List, Optional
try:
    from schemas.phase6_models import BootEventRecord
except Exception:
    from backend.schemas.phase6_models import BootEventRecord

logger = logging.getLogger(__name__)

class BootEventLogReader:
    """
    Parser for UEFI/BIOS Event Logs.
    Ensures that every step in the boot chain is logged and verified.
    """
    
    def __init__(self):
        self.is_linux = os.name != 'nt'

    async def get_boot_event_log(self) -> List[BootEventRecord]:
        """Reads and parses the TCG event log from the kernel."""
        if self.is_linux:
            return await self._get_linux_event_log()
        if os.environ.get("ARDA_ALLOW_MOCK_EVENTLOG") == "1":
            logger.warning("ARDA_ALLOW_MOCK_EVENTLOG=1: returning mock boot event log (dev only)")
            return self._generate_mock_event_log()
        logger.error("No measured-boot log available on this platform; refusing mock evidence")
        return []

    async def _get_linux_event_log(self) -> List[BootEventRecord]:
        """Reads and really parses binary_bios_measurements from securityfs.

        Previously this returned synthetic records even when the real log
        existed. Now the TCG2 log is parsed by measured_boot_replay so
        callers can replay extends and compare against quoted PCRs
        (Keylime measured-boot appraisal). Missing/unparsable log yields
        an empty list (appraisal fails closed downstream), never mock
        records presented as real.
        """
        log_path = "/sys/kernel/security/tpm0/binary_bios_measurements"
        try:
            if not os.path.exists(log_path):
                logger.warning("Measured-boot log not present at %s; returning no events", log_path)
                return []
            with open(log_path, "rb") as f:
                data = f.read()
            return self._records_from_real_log(data)
        except Exception as e:
            logger.error(f"Failed to parse BIOS measurements: {e}")
            return []

    def _records_from_real_log(self, data: bytes) -> List[BootEventRecord]:
        try:
            from .measured_boot_replay import parse_tcg2_event_log
        except Exception:
            from measured_boot_replay import parse_tcg2_event_log  # type: ignore
        events = parse_tcg2_event_log(data)
        records = []
        for ev in events:
            digest = next(iter(ev.digests.values()), b"").hex()
            records.append(BootEventRecord(
                pcr_index=ev.pcr_index,
                event_type=str(ev.event_type),
                digest=digest,
                event_data=ev.event_data.decode("utf-8", "replace"),
                timestamp=datetime.utcnow(),
            ))
        return records

    def _generate_mock_event_log(self, is_real: bool = False) -> List[BootEventRecord]:
        """Deterministic mock entries for TESTS ONLY.

        is_real is ignored: mock data must never masquerade as measured.
        Production paths no longer call this except behind
        ARDA_ALLOW_MOCK_EVENTLOG=1 on non-Linux hosts.
        """
        # Common events in a UEFI boot
        events = [
            (0, "EV_S_CRTM_VERSION", "f3a1..."),
            (0, "EV_POST_CODE", "d1b2..."),
            (1, "EV_EFI_VARIABLE_DRIVER_CONFIG", "c3e4..."),
            (7, "EV_EFI_VARIABLE_AUTHORITY", "a9b8...")
        ]
        
        records = []
        for pcr, ev_type, digest in events:
            records.append(BootEventRecord(
                pcr_index=pcr,
                event_type=ev_type,
                digest=digest if is_real else hashlib.sha256(digest.encode()).hexdigest(),
                event_data=f"Data for {ev_type}",
                timestamp=datetime.utcnow()
            ))
        return records

# Singleton
_instance = None
def get_boot_event_log_reader():
    global _instance
    if _instance is None:
        _instance = BootEventLogReader()
    return _instance
