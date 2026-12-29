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
  await post("/signup/finish", credential.toJSON());
  location.reload();
}

async function logIn() {
  const name = document.getElementById("name").value;
  const { publicKey } = await post("/login/start", { name });
  const options = PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
  const credential = await navigator.credentials.get({ publicKey: options });
  await post("/login/finish", credential.toJSON());
  location.reload();
}

for (const [id, action] of [["signup", signUp], ["login", logIn]]) {
  document.getElementById(id)?.addEventListener("click", () =>
    action().catch((error) => say(error.message || "That did not work."))
  );
}
