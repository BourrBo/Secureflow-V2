from threading import BoundedSemaphore

from fastapi import Depends, HTTPException

from p2.phase01.access import p2_session

_slots = BoundedSemaphore(6)


def graph_capacity(_user_id: str = Depends(p2_session)):
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "Graph work is busy", headers={"Retry-After": "1"})
    try:
        yield
    finally:
        _slots.release()
