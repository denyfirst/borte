// Package lab is Borte's network-namespace lab. It holds tests only.
//
// Each test builds a small world of network namespaces joined by veth
// pairs: the gate, two devices on the internet, a stranger on the
// internet, and the network behind the gate. The gate runs the real engine,
// firewall and kernel WireGuard; the devices run kernel WireGuard with the
// keys the engine gave them. The tests send real packets between them and
// check what arrives.
//
// CI runs the lab as root inside `unshare --net`, like every TestKernel
// test. The namespaces are held by file descriptors only, so nothing is
// left behind when the test process ends.
//
// The two TestServer tests are another matter: they install Borte itself on a
// machine that is thrown away afterwards, lose it, and bring it back on a
// second one.
package lab
