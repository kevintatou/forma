const say = (text) => (document.getElementById("message").textContent = text);

async function post(path, body) {
  const response = await fetch(path, { method: "POST", body: JSON.stringify(body) });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

async function signUp() {
  const name = document.getElementById("name").value;
  const { publicKey } = await post("/signup/start", { name });
  const options = PublicKeyCredential.parseCreationOptionsFromJSON(publicKey);
  const credential = await navigator.credentials.create({ publicKey: options });
  const { codes } = await post("/signup/finish", credential.toJSON());
  say("Save these recovery codes. Each works once and they are not shown again.");
  const list = document.getElementById("codes");
  list.textContent = codes.join("\n");
  const done = document.createElement("button");
  done.textContent = "I saved them";
  done.addEventListener("click", () => location.reload());
  list.after(done);
}

async function recover() {
  const name = document.getElementById("name").value;
  const code = document.getElementById("code").value;
  const { publicKey } = await post("/recover/start", { name, code });
  const options = PublicKeyCredential.parseCreationOptionsFromJSON(publicKey);
  const credential = await navigator.credentials.create({ publicKey: options });
  await post("/recover/finish", credential.toJSON());
  say("New passkey added. Old logins are ended. Now log in.");
}

async function logIn() {
  const name = document.getElementById("name").value;
  const { publicKey } = await post("/login/start", { name });
  const options = PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
  const credential = await navigator.credentials.get({ publicKey: options });
  await post("/login/finish", credential.toJSON());
  location.reload();
}

async function bankId() {
  await post("/bankid/start", {});
  say("Scan with the BankID app.");
  for (;;) {
    const { done, qr } = await post("/bankid/poll", {});
    if (done) return location.reload();
    if (qr) document.getElementById("qr").innerHTML = qr;
    await new Promise((next) => setTimeout(next, 1000));
  }
}

for (const [id, action] of [["signup", signUp], ["login", logIn], ["recover", recover], ["bankid", bankId]]) {
  document.getElementById(id)?.addEventListener("click", () =>
    action().catch((error) => say(error.message || "That did not work."))
  );
}
