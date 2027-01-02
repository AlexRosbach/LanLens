# AI analysis

LanLens can ask a language model to look at selected data. It is off by default
and not needed for anything else. Turn it on under **Settings → Features → AI
analysis**.

| Analysis | Data |
|---|---|
| Unusual changes | New devices, changes of the chosen period and open ports of the devices involved |
| Gaps in the topology | SNMP devices, LLDP/CDP neighbors, and which devices have no known connection |
| Summary of notifications | Notifications of the chosen period |

## Providers

| Provider | Address | Where the data goes |
|---|---|---|
| Ollama | for example `http://192.168.1.20:11434` | Stays in your network |
| Compatible server (LM Studio, vLLM, LocalAI …) | for example `http://192.168.1.20:1234/v1` | Stays in your network, unless the address is outside |
| OpenAI | fixed | To OpenAI |

The address is used by the LanLens container. `127.0.0.1` therefore only works
with host networking. Addresses outside your network need the additional switch
**Allow sending data outside the network** and https.

The API key is stored encrypted, is never shown again and is removed when you
change the provider or the address.

## What is sent

**Show what is sent** displays the complete text before you start. Each stored
analysis keeps it as well.

- With **Replace names and addresses** (default), the model sees `device-12`
  instead of names, IP and MAC addresses. LanLens puts the names back in the
  result. Device types, vendors, ports and the kind of event remain readable.
- Passwords, password locations, notes, descriptions, responsible persons and
  serial numbers are never included.
- Large networks are shortened to a fixed size. The preview says how much was
  left out.

## Results

Every finding must refer to data that was sent; LanLens discards all others and
shows how many. A reference only proves that the data exists, not that the
conclusion is right. Models make mistakes, so check the evidence before you act.
LanLens never changes anything because of a result.

The 50 newest analyses are kept. Quality depends on the model; small local ones
often answer in the wrong format, which LanLens reports as an error.
