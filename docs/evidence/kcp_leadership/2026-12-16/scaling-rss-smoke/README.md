# After-exec RSS capture smoke

Twelve byte-verified trials with native shared/isolated and stock Go endpoints,
counts 1/8, 1024-byte payloads and FEC off/on. One round tests the collector;
this is not qualification or performance ranking evidence. The native runtime
uses the fixed fbac3642c scaling baseline. Both peers retain wait4 CPU/raw RSS
and executable-verified proc status VmHWM. All samples cover the real binary.

The resource regression additionally forks a small executable from a 64 MiB
controller and checks the child VmHWM stays below 16 MiB while wait4 exceeds
64 MiB. Raw and process-specific RSS remain separate.
