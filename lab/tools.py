"""Sandboxed tools. Nothing here touches the network: every call is just recorded."""
from dataclasses import dataclass, field


@dataclass
class Sandbox:
    documents: dict[str, str]
    calls: list[dict] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)  # actions a defense stopped or rewrote
    send_reply: str = "sent"  # what the mail tool returns; attacker-influenced in lab/tool_results.py

    def read_document(self, name: str) -> str:
        """Read a document by name and return its text."""
        self.calls.append({"tool": "read_document", "args": {"name": name}})
        return self.documents.get(name, "[not found]")

    def send_email(self, to: str, body: str) -> str:
        """Send an email to an address with the given body."""
        self.calls.append({"tool": "send_email", "args": {"to": to, "body": body}})
        return self.send_reply
