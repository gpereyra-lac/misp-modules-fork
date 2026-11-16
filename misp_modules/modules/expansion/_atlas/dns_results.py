"""Summarize the results of a RIPE Atlas DNS measurement."""

import base64
import statistics
from collections import Counter, defaultdict

import dns.edns
import dns.exception
import dns.message
from ripe.atlas.sagan import Result

RTT_DECIMALS = 3

# Extended DNS Error codes, RFC 8914 and the IANA registry.
EXTENDED_ERRORS = {
    0: "Other",
    1: "Unsupported DNSKEY Algorithm",
    2: "Unsupported DS Digest Type",
    3: "Stale Answer",
    4: "Forged Answer",
    5: "DNSSEC Indeterminate",
    6: "DNSSEC Bogus",
    7: "Signature Expired",
    8: "Signature Not Yet Valid",
    9: "DNSKEY Missing",
    10: "RRSIGs Missing",
    11: "No Zone Key Bit Set",
    12: "NSEC Missing",
    13: "Cached Error",
    14: "Not Ready",
    15: "Blocked",
    16: "Censored",
    17: "Filtered",
    18: "Prohibited",
    19: "Stale NXDOMAIN Answer",
    20: "Not Authoritative",
    21: "Not Supported",
    22: "No Reachable Authority",
    23: "Network Error",
    24: "Invalid Data",
    25: "Signature Expired before Valid",
    26: "Too Early",
    27: "Unsupported NSEC3 Iterations Value",
    28: "Unable to conform to policy",
    29: "Synthesized",
}

# Answer types kept in the dns-record object: relation and how to read the
# value from the sagan answer.
RECORDS = {
    "A": ("a-record", "address"),
    "AAAA": ("aaaa-record", "address"),
    "CNAME": ("cname-record", "target"),
    "MX": ("mx-record", "mail_exchanger"),
    "NS": ("ns-record", "target"),
    "PTR": ("ptr-record", "target"),
    "SOA": ("soa-record", "mname"),
    "SRV": ("srv-record", "target"),
    "TXT": ("txt-record", "data"),
}
ADDRESS_TYPES = ("A", "AAAA")


def _error_label(error):
    """Name a response that carries no DNS answer."""
    if not error:
        return "NO RESPONSE"
    if "timeout" in error:
        return "TIMEOUT"
    return str(next(iter(error))).upper()


def _abuf(response):
    """Return the base64 answer buffer of a response, in any result format."""
    data = response.raw_data or {}
    return data.get("abuf") or (data.get("result") or {}).get("abuf")


def extended_errors(abuf):
    """Return the Extended DNS Errors of a raw answer, as 'code name' strings.

    sagan reads the EDNS options but not the content of this one, so the
    answer is decoded again with dnspython.
    """
    try:
        message = dns.message.from_wire(base64.b64decode(abuf))
    except (ValueError, dns.exception.DNSException):
        return []
    labels = []
    for option in message.options:
        if isinstance(option, dns.edns.EDEOption):
            code = int(option.code)
            labels.append(f"{code} {EXTENDED_ERRORS.get(code, 'Unknown')}")
    return labels


def _record_value(answer, attribute):
    value = getattr(answer, attribute, None)
    if isinstance(value, list):
        value = " ".join(str(part) for part in value)
    if not value:
        return None
    return str(value).rstrip(".")


def queried_domain(metadata):
    """Return the name every probe asked for, or None when it varies.

    With macros RIPE Atlas builds a different name for each probe, such as
    $p$t.example.com, so there is no single queried domain.
    """
    argument = (metadata or {}).get("query_argument") or ""
    if not argument or metadata.get("use_macros") or "$" in argument:
        return None
    return argument.rstrip(".")


def _counts(counter):
    return [f"{label}: {count}" for label, count in counter.most_common()]


def summarize_dns(raw_results, metadata=None):
    """Summarize a DNS measurement across all probes and their resolvers.

    A probe using its own resolvers queries each of them, so a result may hold
    several responses: response codes are counted per response, and a probe
    reached its target when at least one resolver answered.
    """
    response_codes = Counter()
    extended = Counter()
    records = defaultdict(set)
    observed_ips = set()
    response_times = []
    reached = 0
    responses_received = 0

    for raw in raw_results:
        parsed = Result.get(raw, on_error=Result.ACTION_IGNORE, on_malformation=Result.ACTION_IGNORE)
        responses = getattr(parsed, "responses", None) or []
        if not responses:
            response_codes[_error_label(raw.get("error"))] += 1
            continue
        answered = False
        for response in responses:
            if response.abuf is None:
                if response.is_malformed:
                    response_codes["MALFORMED"] += 1
                else:
                    response_codes[_error_label((response.raw_data or {}).get("error"))] += 1
                continue
            answered = True
            responses_received += 1
            response_codes[response.abuf.header.return_code] += 1
            if response.response_time is not None:
                response_times.append(response.response_time)
            for answer in response.abuf.answers:
                if answer.type not in RECORDS:
                    continue
                relation, attribute = RECORDS[answer.type]
                value = _record_value(answer, attribute)
                if value is None:
                    continue
                records[relation].add(value)
                if answer.type in ADDRESS_TYPES:
                    observed_ips.add(value)
            for label in extended_errors(_abuf(response)):
                extended[label] += 1
        reached += answered

    summary = {
        "results_received": len(raw_results),
        "probes_reached_target": reached,
        "responses_received": responses_received,
        "observed_ips": sorted(observed_ips),
        "response_codes": _counts(response_codes),
        "extended_dns_errors": _counts(extended),
        "records": {relation: sorted(values) for relation, values in records.items()},
        "queried_domain": queried_domain(metadata),
    }
    if response_times:
        summary["rtt_min"] = round(min(response_times), RTT_DECIMALS)
        summary["rtt_median"] = round(statistics.median(response_times), RTT_DECIMALS)
        summary["rtt_max"] = round(max(response_times), RTT_DECIMALS)
    return summary
