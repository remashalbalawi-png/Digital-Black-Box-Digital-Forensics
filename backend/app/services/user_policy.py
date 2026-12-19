def user_transition_violation(
    *,
    actor_id: int,
    target_id: int,
    target_role_code: str,
    requested_role_code: str,
    requested_active: bool,
) -> str | None:
    """Return a stable policy code when a user-management transition is forbidden."""
    if target_role_code == "ADMIN" and (
        requested_active is False or requested_role_code != "ADMIN"
    ):
        return "ADMIN_ACCOUNT_PROTECTED"
    if actor_id == target_id and requested_active is False:
        return "SELF_DISABLE_FORBIDDEN"
    return None
