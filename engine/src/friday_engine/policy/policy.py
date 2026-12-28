"""Proposing, approving and carrying out actions.

Nothing runs when it is proposed. Approving names one stored request by id, and
the stored copy is what runs, so what was confirmed is exactly what happens (T17).
There's no shell and no subprocess here at all.
"""

import webbrowser
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from ..contracts import ActionKind, ActionRequest, ActionStatus, UserFeedback
from ..pipeline import reasons
from ..storage import ActionStore, Database, FindingStore, StorageError, SuppressionStore
from .guides import GUIDES


class Policy:
    def __init__(self, db: Database, open_page: Callable[[str], bool] = webbrowser.open) -> None:
        self._db = db
        self._actions = ActionStore(db)
        self._findings = FindingStore(db)
        self._open_page = open_page

    def propose(
        self, finding_id: UUID, action: ActionKind, params: dict[str, str] | None = None
    ) -> ActionRequest:
        request = ActionRequest(finding_id=finding_id, action=action, params=params or {})
        if action is ActionKind.OPEN_GUIDANCE and request.params["guide_id"] not in GUIDES:
            raise ValueError("unknown guide")
        self._findings.get(finding_id)  # raises if there's no such finding
        self._actions.add(request)
        return request

    def decide(self, action_id: UUID, *, approve: bool) -> ActionRequest:
        proposed = self._actions.get(action_id)
        if not approve:
            return self._move(proposed, ActionStatus.DECLINED)
        # Saved as approved before it runs. If Friday stops half-way, the log says so.
        approved = self._move(proposed, ActionStatus.APPROVED)
        try:
            ok = self._run(approved)
        except StorageError:
            ok = False
        return self._move(approved, ActionStatus.DONE if ok else ActionStatus.FAILED)

    def _move(self, request: ActionRequest, status: ActionStatus) -> ActionRequest:
        new = request.with_status(status)
        self._actions.move(request, new)
        return new

    def _run(self, request: ActionRequest) -> bool:
        match request.action:
            case ActionKind.MARK_BENIGN:
                finding = self._findings.get(request.finding_id)
                self._findings.set_feedback(finding.id, UserFeedback.BENIGN)
                if finding.subject.host is not None:
                    SuppressionStore(self._db).add(
                        finding.subject.host, reasons(finding), datetime.now(UTC)
                    )
                return True
            case ActionKind.DELETE_FINDING:
                self._findings.delete(request.finding_id)
                return True
            case ActionKind.OPEN_GUIDANCE:
                return self._open_page(GUIDES[request.params["guide_id"]].url)
