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

## Remote support

When you ask AutoMatt for help, staff can open remote support from the
portal for a limited time (30 minutes to 8 hours). The add-on then joins
AutoMatt's own support network, and staff can open this Home Assistant's
screen, plus SSH if the SSH add-on is installed with AutoMatt's keys.
Nothing else on your network is reachable, and opening and closing appear in
your activity log in the portal.

Staff sign in as a separate user named **AutoMatt Support**, never as you.
That user is switched on with a new password when support opens, and
switched off with a password nobody knows when it closes. You will see it
under **Settings → People**; please leave it in place.

Remote support closes by itself when its time is up, and is always closed
after the add-on or the machine restarts.

## Updates

New versions appear here like any other add-on update. The portal can't
update the add-on itself.

## Moving from the Ubuntu appliance

Pair the add-on with a new code. The property keeps its devices and history;
the old appliance stops being used.
