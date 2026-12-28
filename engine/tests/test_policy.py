from collections.abc import Callable
from uuid import uuid4

import pytest

from friday_engine.contracts import (
    ActionKind,
    ActionStatus,
    Finding,
    InvalidTransitionError,
    UserFeedback,
)
from friday_engine.policy import GUIDES, Policy, guides_for
from friday_engine.storage import AuditLog, Database, FindingStore, NotFoundError

MakeFinding = Callable[..., Finding]


@pytest.fixture
def finding(db: Database, make_finding: MakeFinding) -> Finding:
    f = make_finding()
    FindingStore(db).save(f)
    return f


def statuses(db: Database) -> list[object]:
    return [e.detail["status"] for e in reversed(AuditLog(db).entries()) if "status" in e.detail]


def test_proposing_does_nothing(db: Database, finding: Finding) -> None:
    Policy(db).propose(finding.id, ActionKind.DELETE_FINDING)
    assert FindingStore(db).count() == 1
    assert statuses(db) == ["proposed"]


def test_approving_runs_it_once(db: Database, finding: Finding) -> None:
    policy = Policy(db)
    request = policy.propose(finding.id, ActionKind.DELETE_FINDING)
    assert policy.decide(request.id, approve=True).status is ActionStatus.DONE
    assert FindingStore(db).count() == 0
    assert statuses(db) == ["proposed", "approved", "done"]
    with pytest.raises(InvalidTransitionError):
        policy.decide(request.id, approve=True)


def test_declining_is_final_and_logged(db: Database, finding: Finding) -> None:
    policy = Policy(db)
    request = policy.propose(finding.id, ActionKind.MARK_BENIGN)
    assert policy.decide(request.id, approve=False).status is ActionStatus.DECLINED
    assert FindingStore(db).get(finding.id).user_feedback is UserFeedback.NONE
    assert statuses(db) == ["proposed", "declined"]
    with pytest.raises(InvalidTransitionError):
        policy.decide(request.id, approve=True)


def test_an_unknown_request_cant_be_approved(db: Database) -> None:
    with pytest.raises(NotFoundError):
        Policy(db).decide(uuid4(), approve=True)


def test_a_failure_is_recorded(db: Database, finding: Finding) -> None:
    policy = Policy(db)
    request = policy.propose(finding.id, ActionKind.DELETE_FINDING)
    FindingStore(db).delete(finding.id)
    assert policy.decide(request.id, approve=True).status is ActionStatus.FAILED
    assert statuses(db)[-1] == "failed"


def test_guidance_opens_only_pages_from_the_table(db: Database, finding: Finding) -> None:
    opened: list[str] = []

    def record(url: str) -> bool:
        opened.append(url)
        return True

    policy = Policy(db, record)
    request = policy.propose(finding.id, ActionKind.OPEN_GUIDANCE, {"guide_id": "apple_phishing"})
    assert opened == []
    policy.decide(request.id, approve=True)
    assert opened == [GUIDES["apple_phishing"].url]


@pytest.mark.parametrize(
    "guide", ["nope", "https://evil.example", "../../etc/passwd", "a; rm -rf ~", ""]
)
def test_other_guides_are_refused(db: Database, finding: Finding, guide: str) -> None:
    with pytest.raises(ValueError):
        Policy(db).propose(finding.id, ActionKind.OPEN_GUIDANCE, {"guide_id": guide})
    assert AuditLog(db).entries() == []


def test_guides_are_https_and_exist(finding: Finding) -> None:
    assert all(g.url.startswith("https://support.") for g in GUIDES.values())
    assert set(guides_for(finding)) <= set(GUIDES)
