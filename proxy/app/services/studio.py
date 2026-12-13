"""Eligibility for the extended read timeout, after normal authorization."""


def is_studio_review(
    configured_id: str, server_id: str, injection_mode: str, method: str | None, name: str
) -> bool:
    return (
        bool(configured_id)
        and configured_id == server_id
        and injection_mode == "service"
        and method == "tools/call"
        and name == "patrol_review"
    )
