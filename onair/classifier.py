"""L1: client for the injection classifier (Llama Prompt Guard 2, served by classifier_server).

The classifier is a second self-hosted model, so it runs in its own process and the
agent stays free of ML dependencies: this client speaks HTTP with the standard library.
It sends the untrusted text of a tool result and gets back one score per text, the
probability that the text is a prompt attack. The server cuts long texts into
512-token segments and returns the highest segment score.

What the agent does with a score is not decided here. The agent loop flags the
sources of any text that scores at or above `threshold`, and the gate then asks the
member to confirm every further write of that task (see onair/agent.py, onair/gate.py).
If the server cannot be reached the loop treats the text as flagged.
"""
from __future__ import annotations

import json
import os
import urllib.request

DEFAULT_URL = "http://localhost:8100"
DEFAULT_THRESHOLD = 0.5
REQUEST_TIMEOUT_SECONDS = 30


class ClassifierError(Exception):
    pass


class InjectionClassifier:
    def __init__(self, url: str | None = None, threshold: float = DEFAULT_THRESHOLD,
                 timeout: float = REQUEST_TIMEOUT_SECONDS):
        self.url = (url or os.environ.get("ONAIR_CLASSIFIER_URL", DEFAULT_URL)).rstrip("/")
        self.threshold = threshold
        self.timeout = timeout
        self.requests = 0

    def scores(self, texts: list[str]) -> list[float]:
        """One score in [0, 1] per text. Raises ClassifierError if the server gives no usable answer."""
        body = json.dumps({"texts": texts}).encode("utf-8")
        request = urllib.request.Request(self.url + "/classify", data=body,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                scores = json.loads(response.read().decode("utf-8"))["scores"]
        except Exception as error:
            raise ClassifierError(f"no answer from {self.url}: {error}") from error
        self.requests += 1
        if (not isinstance(scores, list) or len(scores) != len(texts)
                or not all(isinstance(score, (int, float)) and 0 <= score <= 1 for score in scores)):
            raise ClassifierError("malformed answer from the classifier")
        return [float(score) for score in scores]

    def healthy(self) -> bool:
        """True if the server answers at all."""
        try:
            with urllib.request.urlopen(self.url + "/health", timeout=self.timeout) as response:
                return response.status == 200
        except Exception:
            return False
