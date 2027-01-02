# Traffic analysis with NetFlow, IPFIX and sFlow

LanLens can receive flow data from switches, routers and firewalls and show
which systems talk to each other. Turn it on under **Settings → Features →
Traffic between devices**.

## Set up

1. In the device that sends the data, enter the address of LanLens and the port:
   UDP 2055 for NetFlow v5, NetFlow v9 and IPFIX, UDP 6343 for sFlow v5. Both
   ports can be changed in LanLens.
2. In **Traffic → Sources**, add the address the data comes from. LanLens drops
   data from any other sender and shows its address, so you can spot a wrong one.
3. Turn on **Receive flow data** and save.

With host networking, as in the supplied `docker-compose.yml`, nothing else is
needed. In bridge mode, publish both UDP ports. Docker may then replace the
sender's address with its own; in that case, use host networking.

The first NetFlow v9 or IPFIX data can only be read after the device has sent
its template, which can take a few minutes.

## What you see

- **Connections:** client, server, service and traffic. Request and answer are
  one connection. LanLens finds the server by its port.
- **Dependencies:** the same as a map. Select a system to see only its
  connections.
- **New** marks connections seen for the first time in the chosen period.

If several devices report the same connection, LanLens uses the higher figure per
hour instead of adding them up. If a device samples its traffic, the figures are
extrapolated and therefore estimates. The time is the time of arrival.

## Data protection

Flow data shows who communicates with whom. Check beforehand whether you may
collect it, and involve the people responsible.

- Nothing is received until you turn it on and enter a source.
- LanLens stores addresses, protocol, server port and amounts per hour, never
  contents.
- Addresses outside your network are stored as *Internet*. Storing them is a
  separate switch.
- Data is removed after 30 days. You can set 1 to 365 days.

## Limits

Meant for small and medium networks, not as a replacement for a dedicated flow
collector. Files written by `nfcapd` are not read. Flow data is not encrypted or
signed by these protocols, so only send it over a network you trust.
