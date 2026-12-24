from typing import Any, Dict, List

from app.parsers.base import BaseParser
from app.parsers.generic_log import GenericLogParser
from app.parsers.json_records import classify_record, load_json_records
from app.parsers.suricata import SuricataParser
from app.parsers.wazuh import WazuhParser
from app.parsers.windows_event import WindowsEventParser


class MixedJsonParser(BaseParser):
    """
    Parser for JSON files that combine records from several tools
    (for example a SIEM export holding both Wazuh and Suricata alerts).
    Each record is routed to the parser of the tool that produced it.
    """

    def __init__(self):
        self._parsers = {
            "wazuh": WazuhParser(),
            "suricata": SuricataParser(),
            "windows": WindowsEventParser(),
            "generic": GenericLogParser(),
        }

    def parse(self, content: str) -> List[Dict[str, Any]]:
        events = []
        for item in load_json_records(content):
            event = self._parsers[classify_record(item)].parse_record(item)
            if event:
                events.append(event)
        return events
