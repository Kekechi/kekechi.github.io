function runCode() {
  const code = document.getElementById("code").value;
  let output = "";

  if (code.includes("expect") && code.includes("TCP")) {
    output = "✔ SYN-ACK received\nTCP.flags = SA\nIP.src = 10.0.0.1";
  }
  else if (code.includes("UDP")) {
    output = "✔ DNS Packet Captured\nPayload: example.com";
  }
  else if (code.includes("Malformed")) {
    output = "⚠ Malformed packet sent\nFirewall dropped packet";
  }
  else {
    output = "✔ Execution successful";
  }

  document.getElementById("output").innerText = output;
}

function loadExample(type) {
  const editor = document.getElementById("code");

  if (type === 1) {
    editor.value = `layer SynLayer = TCP { flags: "S" }
packet SynPacket = IP { dst: "10.0.0.1" } / SynLayer
send(SynPacket)`;
  }

  if (type === 2) {
    editor.value = `filter IsDNS = UDP { dport: 53 }
var cap = expect(IsDNS)
print(cap.UDP.payload)`;
  }

  if (type === 3) {
    editor.value = `packet Malformed = IP() / TCP() / TCP()
send(Malformed)`;
  }
}

function scrollToPlayground() {
  document.getElementById("playground").scrollIntoView({ behavior: "smooth" });
}
