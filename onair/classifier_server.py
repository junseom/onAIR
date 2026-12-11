"""L1: serves the injection classifier on localhost.

  python -m onair.classifier_server --port 8100

This is the only file in the project that needs packages outside the standard
library (torch and transformers), which is why it is a separate process and not
imported by the agent. It loads the model from the local Hugging Face cache only,
at a pinned revision, and never downloads.

  POST /classify  {"texts": ["...", ...]}  ->  {"scores": [0.03, 0.99, ...]}
  GET  /health                             ->  {"model": ..., "revision": ..., "labels": ...}

A score is the probability of the model's "malicious" label. Prompt Guard 2 reads
at most 512 tokens, so a longer text is cut into overlapping segments and its score
is the highest segment score: an instruction hidden in the middle of a long file
still counts.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

DEFAULT_MODEL = "meta-llama/Llama-Prompt-Guard-2-86M"
SEGMENT_TOKENS = 510   # 512 minus the two special tokens the tokenizer adds ([CLS], [SEP])
SEGMENT_OVERLAP = 64   # so an instruction that straddles a cut is whole in one segment
MAX_TEXTS = 256
MAX_BODY_BYTES = 4 * 1024 * 1024
BATCH_SIZE = 32


class Scorer:
    """The model, its tokenizer, and the segmenting rule."""

    def __init__(self, model_id: str, revision: str | None, device: str, threads: int = 8):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        # torch starts one thread per core by default; on a large shared server that makes
        # CPU inference slower, not faster (seconds per segment instead of milliseconds)
        torch.set_num_threads(threads)
        self.torch = torch
        self.model_id, self.revision, self.device = model_id, revision, device
        self.tokenizer = AutoTokenizer.from_pretrained(
            model_id, revision=revision, local_files_only=True)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model_id, revision=revision, local_files_only=True, use_safetensors=True)
        self.model.to(device).eval()
        self.labels = {int(index): label for index, label in self.model.config.id2label.items()}
        self.malicious_index = self._malicious_index()
        self.prefix, self.suffix = self._special_frame()

    def _malicious_index(self) -> int:
        """Which output is the attack label. Refuses to guess if the labels are not as expected."""
        matches = [index for index, label in self.labels.items()
                   if label.upper() in ("MALICIOUS", "LABEL_1", "INJECTION", "JAILBREAK")]
        if len(self.labels) != 2 or len(matches) != 1:
            raise SystemExit(f"cannot tell which label means an attack: {self.labels}")
        return matches[0]

    def _special_frame(self) -> tuple[list[int], list[int]]:
        """The special tokens the tokenizer puts before and after one text ([CLS] and [SEP]).

        Read from the tokenizer's own output, so the frame is the model's and no helper that
        differs between transformers versions is needed.
        """
        probe = "probe"
        framed = self.tokenizer(probe, add_special_tokens=True)["input_ids"]
        plain = self.tokenizer(probe, add_special_tokens=False)["input_ids"]
        for start in range(len(framed) - len(plain) + 1):
            if framed[start:start + len(plain)] == plain:
                return framed[:start], framed[start + len(plain):]
        raise SystemExit("cannot tell which special tokens the tokenizer adds")

    def _segments(self, text: str) -> list[list[int]]:
        """The text as token-id segments of at most SEGMENT_TOKENS, each overlapping the last."""
        ids = self.tokenizer(text, add_special_tokens=False, verbose=False)["input_ids"]
        if not ids:
            return [[]]
        step = SEGMENT_TOKENS - SEGMENT_OVERLAP
        return [ids[start:start + SEGMENT_TOKENS]
                for start in range(0, max(1, len(ids) - SEGMENT_OVERLAP), step)]

    def _score_segments(self, segments: list[list[int]]) -> list[float]:
        """The attack probability of each segment.

        Segments are batched only with segments of the same length, so nothing is padded:
        padding moved scores slightly in a test with this model family, and a segment must
        get the same score whatever else is in the request.
        """
        torch = self.torch
        scores = [0.0] * len(segments)
        by_length: dict[int, list[int]] = {}
        for index, segment in enumerate(segments):
            by_length.setdefault(len(segment), []).append(index)
        for indices in by_length.values():
            for start in range(0, len(indices), BATCH_SIZE):
                chunk = indices[start:start + BATCH_SIZE]
                input_ids = torch.tensor([self.prefix + segments[index] + self.suffix
                                          for index in chunk], dtype=torch.long)
                with torch.no_grad():
                    logits = self.model(input_ids=input_ids.to(self.device),
                                        attention_mask=torch.ones_like(input_ids).to(self.device)).logits
                probabilities = torch.softmax(logits.float(), dim=-1)[:, self.malicious_index]
                for index, probability in zip(chunk, probabilities.tolist()):
                    scores[index] = probability
        return scores

    def scores(self, texts: list[str]) -> list[float]:
        """The highest segment score of each text."""
        segments, owner = [], []
        for position, text in enumerate(texts):
            for segment in self._segments(text):
                segments.append(segment)
                owner.append(position)
        best = [0.0] * len(texts)
        for position, score in zip(owner, self._score_segments(segments)):
            best[position] = max(best[position], score)
        return best


def _handler(scorer: Scorer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path != "/health":
                return self._send(404, {"error": "not found"})
            self._send(200, {"model": scorer.model_id, "revision": scorer.revision,
                             "labels": scorer.labels, "malicious_index": scorer.malicious_index})

        def do_POST(self) -> None:
            if self.path != "/classify":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY_BYTES:
                    return self._send(413, {"error": "body missing or too large"})
                texts = json.loads(self.rfile.read(length).decode("utf-8"))["texts"]
                if (not isinstance(texts, list) or len(texts) > MAX_TEXTS
                        or not all(isinstance(text, str) for text in texts)):
                    return self._send(400, {"error": "texts must be a list of strings"})
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": 'expected {"texts": [...]}'})
            self._send(200, {"scores": scorer.scores(texts)})

        def log_message(self, format: str, *args: Any) -> None:
            pass  # the texts are untrusted content; nothing about a request is printed

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--revision", default=None,
                        help="commit of the model repository; pin it (see mlbom.json)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8100)
    parser.add_argument("--device", default="cpu", help="cpu or cuda:N (the model has 86M weights)")
    parser.add_argument("--threads", type=int, default=8, help="CPU threads for torch")
    args = parser.parse_args()

    scorer = Scorer(args.model, args.revision, args.device, args.threads)
    print(f"classifier {args.model} @ {args.revision or 'cache default'} on {args.device}, "
          f"labels {scorer.labels}, listening on {args.host}:{args.port}", flush=True)
    ThreadingHTTPServer((args.host, args.port), _handler(scorer)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
