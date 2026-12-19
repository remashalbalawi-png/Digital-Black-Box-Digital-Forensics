from app.services.user_policy import user_transition_violation


def test_admin_cannot_be_disabled():
    assert user_transition_violation(
        actor_id=1,
        target_id=2,
        target_role_code="ADMIN",
        requested_role_code="ADMIN",
        requested_active=False,
    ) == "ADMIN_ACCOUNT_PROTECTED"


def test_admin_cannot_be_demoted():
    assert user_transition_violation(
        actor_id=1,
        target_id=2,
        target_role_code="ADMIN",
        requested_role_code="SOC_ANALYST",
        requested_active=True,
    ) == "ADMIN_ACCOUNT_PROTECTED"


def test_user_cannot_disable_self():
    assert user_transition_violation(
        actor_id=4,
        target_id=4,
        target_role_code="SOC_ANALYST",
        requested_role_code="SOC_ANALYST",
        requested_active=False,
    ) == "SELF_DISABLE_FORBIDDEN"


def test_admin_can_disable_non_admin_user():
    assert user_transition_violation(
        actor_id=1,
        target_id=4,
        target_role_code="SOC_ANALYST",
        requested_role_code="SOC_ANALYST",
        requested_active=False,
    ) is None
