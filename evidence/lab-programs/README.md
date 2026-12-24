# Recording with program names (finding P1)

`loopback.pcapng` was recorded on 24 December 2026 in a throwaway cloud machine with Wireshark 5.0.0's
own `dumpcap -i lo --process-info`, built from the official source. A small Python web server listened
on port 8099 and four clients asked it for one page each, in this order:

| TCP stream | Client | What Wireshark wrote down |
|---|---|---|
| 0 | curl, to 127.0.0.1 (the page takes 1.2 s) | curl and the server |
| 1 | curl, to the machine's own address | curl and the server |
| 2 | wget, to 127.0.0.1 | the server only |
| 3 | Python, to 127.0.0.1 | both Python programs |

What it shows: each packet lists the sender first. Stream 2 is why Stallmark does not name a program
when it saw only one on a connection inside one computer: here the only name is the one that answered.
