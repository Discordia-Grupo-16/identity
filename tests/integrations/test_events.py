import logging
import uuid

import anyio.to_thread
import pytest
from discordia_pubsub import Envelope
from discordia_pubsub.testing import InMemoryBus

from app.integrations.events import (
    PRODUCER,
    USER_SUSPENDED,
    BusEventPublisher,
    DisabledEventPublisher,
)

DATA = {"userId": "u", "suspendedBy": "s"}


class FailingBus:
    async def publish(self, event: Envelope) -> None:
        raise RuntimeError("broker down")

    async def subscribe(self, subscription, handler) -> None:
        raise NotImplementedError


async def test_bus_publisher_publishes_envelope_from_worker_thread() -> None:
    bus = InMemoryBus()
    publisher = BusEventPublisher(bus)
    correlation = str(uuid.uuid4())

    # Sync endpoints run in an anyio worker thread: reproduce that.
    await anyio.to_thread.run_sync(publisher.publish, USER_SUSPENDED, DATA, correlation)

    events = bus.published_of(USER_SUSPENDED)
    assert len(events) == 1
    assert events[0].producer == PRODUCER == "identity"
    assert events[0].data == DATA
    assert events[0].correlation_id == correlation


async def test_bus_publisher_generates_correlation_id_when_none() -> None:
    bus = InMemoryBus()
    publisher = BusEventPublisher(bus)

    await anyio.to_thread.run_sync(publisher.publish, USER_SUSPENDED, DATA, None)

    (event,) = bus.published_of(USER_SUSPENDED)
    assert str(uuid.UUID(event.correlation_id)) == event.correlation_id


async def test_bus_publisher_swallows_publish_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    publisher = BusEventPublisher(FailingBus())

    with caplog.at_level(logging.ERROR):
        await anyio.to_thread.run_sync(
            publisher.publish, USER_SUSPENDED, DATA, str(uuid.uuid4())
        )

    assert "event publish failed" in caplog.text


async def test_bus_publisher_swallows_unbuildable_events(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bus = InMemoryBus()
    publisher = BusEventPublisher(bus)

    with caplog.at_level(logging.ERROR):
        await anyio.to_thread.run_sync(publisher.publish, "not-an-event", DATA, None)

    assert "event not built" in caplog.text
    assert bus.published == []


def test_disabled_publisher_only_logs(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        DisabledEventPublisher().publish(USER_SUSPENDED, DATA, None)

    assert "event bus disabled, dropping identity.user.suspended" in caplog.text
