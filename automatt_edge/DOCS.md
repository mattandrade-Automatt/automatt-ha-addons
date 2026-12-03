# AutoMatt Edge

Connects this Home Assistant to the AutoMatt host portal, so the portal can
show the property's devices, raise alerts and run commands such as locking
the door.

## Setting it up

1. In the portal, open the property → **Settings** → **Appliance** → **Set up**,
   and choose **Generate a code manually**.
2. Here, open the **Configuration** tab. Enter the **Portal address** and the
   **Pairing code**, then save.
3. Open the **Info** tab, turn on **Start on boot** and **Watchdog**, and start
   the add-on.

Within a minute the portal shows the appliance as online. The pairing code is
used once and then cleared from the configuration.

You don't need a Home Assistant access token: the add-on is given one
automatically.

## Updates

New versions appear here like any other add-on update. The portal can't
update the add-on itself.

## Moving from the Ubuntu appliance

Pair the add-on with a new code. The property keeps its devices and history;
the old appliance stops being used.
