"""An unofficial, read-only Python client for the Comma Compliance API. Standard library only."""

import hashlib
import json
import time
from collections import namedtuple
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

__all__ = ["Check", "Comma", "CommaError"]

_MAX_WAIT = 60
_CHUNK = 1 << 16

# result is "match", "mismatch" or "cannot check"
Check = namedtuple("Check", "result reason")


class CommaError(Exception):
    """status is the HTTP status, or None when there was no answer. retry_after is in seconds."""

    def __init__(self, message, status=None, code=None, body=None, retry_after=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body
        self.retry_after = retry_after


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):  # urllib would send the token along to the new address
        return None


_open = build_opener(_NoRedirect).open


class Comma:
    def __init__(self, token, base_url="https://app.commacompliance.com/api/v1", timeout=60, max_retries=3):
        if not token or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError("Comma needs a token without spaces or line breaks")
        self._token = token
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._max_retries = max_retries

    def get(self, path, **query):
        """One answer, for example get("/teams/42")."""
        with self._request(path, query) as answer:
            return _json(answer)

    def all(self, path, **query):
        """Every item of a list, for example all("/message_threads/7/messages"). Reads the next page when it is needed."""
        while True:
            with self._request(path, query) as answer:
                items, after = _json(answer), answer.headers.get("Pagination-Next")
            if not isinstance(items, list):
                raise CommaError(f"{path} did not answer with a list", 200, body=items)
            yield from items
            if not after:
                return
            if after == str(query.get("after")):
                raise CommaError(f"{path} gave the same page again", 200)
            query["after"] = after

    def records(self, team_id, **filters):
        """Every sealed record of a team. Filters: record_type, source_id, archived_from, archived_to."""
        return self.all(f"/teams/{_id(team_id)}/worm_records", **filters)

    def record(self, record_id):
        return self.get(f"/worm_records/{_id(record_id)}")

    def search(self, team_id, q=None, **filters):
        """Every search hit. Raises when the search did not work, because Comma then answers 200 with no records."""
        path, read, page = f"/teams/{_id(team_id)}/worm_records/search", 0, 1
        while True:
            answer = self.get(path, q=q, page=page, **filters)
            if not answer.get("search_available") or answer.get("degraded"):
                why = "failed" if answer.get("search_available") else "is not available for this team"
                raise CommaError(f"The search {why}, so its empty list does not mean that nothing was found", 200, body=answer)
            yield from answer["records"]
            read, page = read + len(answer["records"]), page + 1
            if not answer["records"] or read >= answer["total"]:
                return

    def verify(self, record_id, file=None):
        """Compares a sealed record with its content_hash, and says so when the API gives no way to do that.

        file is the path of the archived file, for the record types artifact_version and attachment.
        An inbound_email is downloaded, which needs the worm_extract scope and writes a line in Comma's audit log.
        """
        record = self.record(record_id)
        kind, integrity = record["record_type"], record.get("integrity") or {}
        expected = integrity.get("content_hash") or ""
        if integrity.get("hash_algorithm") != "sha256" or len(expected) != 64:
            return Check("cannot check", f"the hash algorithm is {integrity.get('hash_algorithm')!r}, and only sha256 is known here")

        if kind == "inbound_email":
            return self._verify_email(record_id, expected)
        if kind in ("artifact_version", "attachment"):
            if file is None:
                return Check("cannot check", "the hash is of the archived file, which the API does not serve. Pass file=")
            with open(file, "rb") as opened:
                if _sha256(opened) == expected:
                    return Check("match", "the file is the one that was sealed")
            if kind == "attachment":  # the API gives no sign of which of the two hashes this is
                return Check("cannot check", "the file differs, but some attachments are sealed with a hash of their metadata instead")
            return Check("mismatch", "the file is not the one that was sealed")
        return Check("cannot check", f"the hash of a {kind} depends on a field order that the API does not keep. Ask Comma for a fixity attestation")

    def _verify_email(self, record_id, expected):
        try:
            answer = self._request(f"/worm_records/{_id(record_id)}/raw", {}, once=True)
        except CommaError as error:
            if error.status == 410:
                return Check("cannot check", "the original bytes are gone for good")
            raise
        with answer:
            content_type = answer.headers.get_content_type()
            pinned = answer.headers.get("WORM-Content-Hash", "")
            try:
                found = _sha256(answer)
            except (OSError, HTTPException) as error:
                raise CommaError("The download broke off") from error
        if content_type == "application/json":
            return Check("cannot check", "this email has no original any more, only its metadata")
        if pinned and pinned != f"sha-256={expected}":  # says that the API disagrees with itself, not that the email changed
            return Check("cannot check", "the download names another content_hash than the record")
        if found == expected:
            return Check("match", "the original email is the one that was sealed")
        if content_type != "message/rfc822":
            return Check("cannot check", f"the bytes differ, but they came as {content_type} and not as an email")
        return Check("mismatch", "the original email is not the one that was sealed")

    def _request(self, path, query, once=False):
        query = {name: value for name, value in query.items() if value is not None}
        url = self._base_url + path + (f"?{urlencode(query)}" if query else "")
        for attempt in range(self._max_retries + 1):
            request = Request(url, headers={"Authorization": f"Bearer {self._token}", "Accept": "*/*" if once else "application/json"})
            last = attempt == self._max_retries
            try:
                return _open(request, timeout=self._timeout)
            except HTTPError as error:
                with error:
                    failure = _failure(path, error)
                # A download writes an audit line each time, so it is only asked for again after a 429
                wait = failure.retry_after if error.code == 429 else 2**attempt if error.code >= 500 and not once else None
                if last or wait is None or wait > _MAX_WAIT:
                    raise failure from None
            except (OSError, HTTPException) as error:
                if last or once:
                    raise CommaError(f"No answer from {path}") from error
                wait = 2**attempt
            time.sleep(wait)


def _failure(path, error):
    try:
        body = json.loads(error.read())
    except (OSError, ValueError, HTTPException):
        body = None
    problem = body.get("error") if isinstance(body, dict) else None
    # The docs show {"error": {"code", "message"}}. The server was seen to send {"error": "text"}.
    code, message = (problem.get("code"), problem.get("message")) if isinstance(problem, dict) else (None, problem)
    return CommaError(f"{path} answered {error.code}: {message or error.reason}", error.code, code, body, _wait(error.headers) if error.code == 429 else None)


def _wait(headers):
    for name, start in (("Retry-After", 0), ("X-RateLimit-Reset", time.time())):  # the docs show a time in epoch seconds
        try:
            return max(float(headers[name]) - start, 0) + 0.5
        except (TypeError, ValueError):
            pass
    return _MAX_WAIT


def _json(answer):
    try:
        return json.loads(answer.read())
    except (OSError, ValueError, HTTPException) as error:
        raise CommaError("The answer broke off or is not JSON", answer.status) from error


def _sha256(stream):
    digest = hashlib.sha256()
    while chunk := stream.read(_CHUNK):
        digest.update(chunk)
    return digest.hexdigest()


def _id(value):
    if not str(value).isalnum():
        raise ValueError(f"{value!r} is not an id")
    return value
