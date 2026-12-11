# Changelog

## 0.4.3

- Readings keep flowing after Home Assistant restarts or updates. When Home
  Assistant closed the connection normally, the add-on did not notice, so it
  never reconnected and stopped sending sensor changes while still showing
  as connected.

## 0.4.2

- The AutoMatt Support login works every time remote support opens, not just
  the first: it is now created when support opens and deleted when it
  closes. (Home Assistant lets only its owner change another user's
  password, and the add-on is not the owner.)

## 0.4.1

- Remote support reaches the Home Assistant screen when Home Assistant listens
  on a port other than 8123 (its `server_port`): the add-on asks the
  Supervisor which port it uses. Staff still open :8123.

## 0.4.0

- Automations: the portal can show why recent runs of an automation did or
  did not go through (which condition was false, or the error), and read,
  edit, create, delete and restore automations kept in Home Assistant's
  editor. Home Assistant validates every change here before it is saved.
- Remote support for AutoMatt staff, on request and for a limited time:
  the add-on joins AutoMatt's own support network and lets staff reach this
  Home Assistant's screen (and SSH, if the SSH add-on is installed), never
  the network behind it. It closes on its own and never survives a restart.
- While remote support is open, staff sign in to Home Assistant as their own
  "AutoMatt Support" user, which works only during that window.

## 0.3.5

- Reaches the portal over port 443 when the network blocks the broker's
  port 8883 (some building and hotel Wi-Fi), and moves back once 8883 works.
- Tells the portal which way it is connected, shown to AutoMatt staff.

## 0.3.4

- Same agent as the Ubuntu appliance 0.3.4: Home Assistant automations shown
  in the portal and switched on and off from it, logs and network checks for
  AutoMatt support, and a user agent Cloudflare accepts (pairing and photo
  uploads were refused before).
- Updates still come from the add-on store. Remote access and the support
  actions that need root are for AutoMatt's Ubuntu appliances only.

## 0.2.0

- First version as a Home Assistant OS add-on.
