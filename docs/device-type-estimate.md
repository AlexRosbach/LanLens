# Device type estimates

LanLens can estimate the type of a device from what it sees on the network.
Turn it on under **Settings → Features → Device type estimates**.

## What you see

**Device types** lists devices whose type is *Unknown* and for which LanLens has
a suggestion, with its probability and the reasons for and against it.

- **Confirm** writes the suggestion into the device.
- **Reject** keeps the type and does not suggest the same one again.
- **Set another type** corrects the suggestion.

Documented types are never changed. If the estimate clearly disagrees with a
documented type, the device appears under the state **Differs from documentation**. Every decision
is recorded in the device history and in a separate log
(`GET /api/device-types/reviews`).

Suggestions start at 60 %. Applying them automatically is off by default and only
affects devices that are still *Unknown* and reach the second threshold (85 %).

## What the estimate uses

Vendor of the MAC address, host names, open ports of the latest port scan,
mDNS/SSDP services, LLDP/CDP capabilities, the DHCP vendor class, SNMP
interfaces and learned addresses, and virtual machine relations. Notes,
descriptions and credentials are not used.

Everything is calculated inside LanLens. Nothing is sent anywhere.

## How good is it?

The method adds weighted evidence and turns it into probabilities. The weights
were set by hand and the calibration was checked on **360 synthetic examples**
(`backend/tests/fixtures/device_type_examples.json`). On the half not used for
calibration, 84 % were right, compared with 57 % for the fixed rules used during
discovery. These are invented profiles, not measurements from real networks, so
expect other figures in yours.

The settings of the page show how often the estimate agrees with the types you
documented. That is the figure that counts for your network.

## Other models

The method is one provider behind a small interface (`PROVIDERS` in
`backend/services/device_type_engine.py`). A trained model or a separate
container is not included.
