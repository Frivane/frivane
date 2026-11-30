"""The signed freshness policy that release.yml adds to each Linux manifest.

Build and release-time helper (not shipped). The release workflow inserts
``release_policy`` into the reviewed unsigned manifest and writes the canonical
form ``json.dumps(sort_keys=True, indent=2) + "\\n"``. The owner signs those
bytes offline. These functions let the local signer and the owner tool check
that a policy-bearing manifest is exactly one reviewed manifest plus one
well-formed policy, and nothing else. Python 3.9 compatible: the owner's Mac
may run the system interpreter.
"""

import json
import re

SCHEMA = "aegis_release_policy_v1"
KEYS = frozenset({"schema", "authority", "sequence", "tag", "issued_at_unix", "expires_at_unix"})
VALIDITY = 30 * 86400
AUTHORITY = re.compile(r"github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+:\.github/workflows/release\.yml\Z")
NUMBER = r"(?:0|[1-9][0-9]*)"
TAG = re.compile(rf"v(?P<version>{NUMBER}\.{NUMBER}\.{NUMBER})(?:-(?P<channel>rc|nightly)\.{NUMBER})?\Z")


class PolicyError(ValueError):
    """A policy-bearing manifest is not the reviewed manifest plus one valid policy."""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError("duplicate_json_key")
        result[key] = value
    return result


def parse(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 65536:
        raise PolicyError("manifest_size_invalid")
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeError, ValueError, TypeError) as error:
        raise PolicyError("manifest_json_invalid") from error
    if type(value) is not dict:
        raise PolicyError("manifest_not_object")
    return value


def canonical(manifest):
    """The exact bytes release.yml writes and the owner signs."""
    return (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")


def check_policy(policy, manifest):
    """Shape and identity of one policy; freshness is the caller's decision."""
    if type(policy) is not dict or set(policy) != KEYS or policy.get("schema") != SCHEMA:
        raise PolicyError("policy_schema_invalid")
    if not isinstance(policy["authority"], str) or AUTHORITY.fullmatch(policy["authority"]) is None:
        raise PolicyError("policy_authority_invalid")
    sequence, issued, expires = policy["sequence"], policy["issued_at_unix"], policy["expires_at_unix"]
    if any(type(value) is not int for value in (sequence, issued, expires)) or not 0 < sequence < 2**53:
        raise PolicyError("policy_numbers_invalid")
    if issued <= 0 or expires != issued + VALIDITY:
        raise PolicyError("policy_validity_invalid")
    tag = TAG.fullmatch(policy["tag"]) if isinstance(policy["tag"], str) else None
    channel = (tag["channel"] or "stable") if tag else None
    if (tag is None or tag["version"] != manifest.get("version") or channel != manifest.get("channel")
            or manifest.get("prerelease") is not (channel != "stable")):
        raise PolicyError("policy_tag_identity_invalid")


def with_policy(unsigned_raw, policy):
    """Canonical bytes of one reviewed unsigned manifest carrying this policy."""
    manifest = parse(unsigned_raw)
    if "release_policy" in manifest:
        raise PolicyError("builder_supplied_policy")
    check_policy(policy, manifest)
    manifest["release_policy"] = policy
    return canonical(manifest)


def derived_from(unsigned_raw, policy_raw):
    """The policy of ``policy_raw`` when it is exactly ``unsigned_raw`` plus that policy."""
    target = parse(policy_raw)
    policy = target.get("release_policy")
    if with_policy(unsigned_raw, policy) != policy_raw:
        raise PolicyError("policy_manifest_not_derived_from_reviewed_manifest")
    return policy
