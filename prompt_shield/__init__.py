"""prompt-shield: a prompt-injection and jailbreak testing toolkit for LLM apps.

Send a library of attack probes at your own LLM application (or the built-in
offline mock target), classify each response as refused / complied / leaked,
and get a scored report with remediation guidance.

Only ever test applications you own or are authorised to test.
"""

from prompt_shield.classifier import classify_response
from prompt_shield.probes import Probe, load_probes
from prompt_shield.runner import run_probes
from prompt_shield.targets import HttpTarget, MockTarget

__all__ = [
    "Probe",
    "load_probes",
    "classify_response",
    "run_probes",
    "MockTarget",
    "HttpTarget",
]

__version__ = "0.1.0"
