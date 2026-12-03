#!/usr/bin/with-contenv bashio
# with-contenv passes SUPERVISOR_TOKEN through, which is how the agent knows it
# is an add-on. exec, so the Supervisor's SIGTERM reaches the agent and it can
# publish "offline" and drain its queue before stopping.
bashio::log.info "Starting AutoMatt Edge"
exec python3 -m automatt_edge.cli run
