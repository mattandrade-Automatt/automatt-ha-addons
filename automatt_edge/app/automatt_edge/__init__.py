"""
AutoMatt Edge — the on-property agent.

Ships two ways: natively under systemd on Ubuntu (SDR §6.2), where Docker is
deliberately NOT required, and as a Home Assistant OS add-on, where the
Supervisor runs it in a container and owns the radios (ADR-0014).

Module boundaries mirror SDR §20:

    config      operator configuration + issued machine identity
    store       durable SQLite outbox and config cache
    ha_adapter  the ONLY module that knows Home Assistant exists
    mapping     entity state -> normalized capability events
    enrollment  pairing-code exchange for a machine identity
    agent       supervisor: wires the above together and keeps them running
    haos        what differs when running as a Home Assistant OS add-on
"""

__version__ = "0.4.3"
