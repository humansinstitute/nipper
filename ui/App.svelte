<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount, tick } from "svelte";
  type Rule = {
    npub: string;
    credential: string;
    resource: string;
    action: string;
    effect: string;
  };
  type Credential = {
    id: string;
    action: string;
    origin: string;
    image: string;
    app: string;
  };
  type Data = {
    rules: Rule[];
    credentials: Credential[];
    encrypted: boolean;
    audit: { time: number; actor: string; result: string; action: string }[];
  };
  let data: Data = $state({
    rules: [],
    credentials: [],
    encrypted: false,
    audit: [],
  });
  let page = $state("Vault"),
    connected = $state(false),
    msg = $state(""),
    id = $state(""),
    token = $state(""),
    origin = $state(""),
    app = $state(""),
    image = $state(""),
    action = $state("github.repo");
  let draft: Rule[] = $state([]),
    review: { before: Rule[]; after: Rule[]; review: string } | null =
      $state(null);
  let npub = $state(""),
    credential = $state(""),
    resource = $state(""),
    effect = $state("allow"),
    template = $state(""),
    confirm = $state("");
  let selected = $derived(data.credentials.find((c) => c.id === credential));
  async function call(payload: object) {
    return JSON.parse(
      await invoke<string>("manage", { body: JSON.stringify(payload) }),
    );
  }
  async function run(fn: () => Promise<void>) {
    msg = "";
    try {
      await fn();
    } catch {
      msg =
        "Request declined. Check your inputs, current review and admin socket.";
    }
  }
  async function refresh() {
    connected = false;
    data = await call({ op: "status" });
    connected = true;
    draft = [...data.rules];
    review = null;
    credential = data.credentials[0]?.id ?? "";
    confirm = "";
  }
  onMount(() => {
    void run(async () => {
      await refresh();
      await tick();
      await invoke("ready");
    });
  });
  async function put() {
    const value = {
      action,
      token,
      ...(action === "github.repo" ? {} : { origin, image, app }),
    };
    token = "";
    await call({ op: "put", id, value });
    id = "";
    await refresh();
    msg = "Credential saved.";
  }
  async function simulate() {
    let args =
      selected?.action === "github.repo"
        ? ["gh", "repo", "view", resource]
        : ["caprover", "deploy", "-a", resource];
    msg =
      "Active policy · " +
      (
        await call({ op: "simulate", credential, npub, args })
      ).decision.toUpperCase();
  }
  async function check(rules: Rule[]) {
    review = null;
    review = await call({ op: "review", rules });
    draft = review!.after;
  }
  async function apply() {
    if (review) {
      await call({ op: "apply", rules: review.after, review: review.review });
      await refresh();
      msg = "Policy active.";
    }
  }
</script>

<aside>
  <strong><b>✳</b> Nipper</strong><small>ACCESS CONTROL</small>
  {#each ["Vault", "Policies", "Simulator", "Activity"] as p}
    <button
      class={{ active: page === p }}
      onclick={() => {
        page = p;
        msg = "";
        token = "";
        confirm = "";
      }}>{p}</button
    >
  {/each}
  <footer>
    <i></i>{connected
      ? data.encrypted
        ? "Encrypted vault"
        : "Memory only"
      : "Disconnected"}<br />Nipper · v0.1
  </footer>
</aside>
<main>
  <header>
    <h1>{page}</h1>
    <button onclick={() => run(refresh)}>Reload & reset draft</button>
  </header>
  {#if msg}<p role="status">{msg}</p>{/if}
  {#if page === "Vault"}
    <p>
      Credentials stay in the daemon. Agents receive only operation results.
    </p>
    {#each data.credentials as c}
      <section>
        <div>
          <strong>{c.id}</strong> · {c.action}<br />{c.app}
          {c.origin}
          {c.image}
        </div>
        {#if confirm === c.id}<button
            class="danger"
            onclick={() =>
              run(async () => {
                await call({ op: "remove", id: c.id });
                await refresh();
              })}>Delete credential and rules</button
          ><button onclick={() => (confirm = "")}>Cancel</button>
        {:else}<button onclick={() => (confirm = c.id)}>Remove</button>{/if}
      </section>
    {:else}<article>No credentials loaded.</article>{/each}
    <h2>Add credential</h2>
    <article>
      <div class="grid">
        <label>Alias<input bind:value={id} placeholder="release" /></label>
        <label
          >Adapter<select bind:value={action}
            ><option value="github.repo">GitHub · repository check</option
            ><option value="caprover.deploy">CapRover · deploy</option></select
          ></label
        >
        {#if action !== "github.repo"}<label
            >HTTPS origin<input bind:value={origin} /></label
          ><label>Pinned app<input bind:value={app} /></label><label
            >Image reference<input bind:value={image} /></label
          >{/if}
        <label
          >Access token<input
            type="password"
            autocomplete="off"
            bind:value={token}
          /></label
        >
      </div>
      <button class="primary" disabled={!id || !token} onclick={() => run(put)}
        >Store credential</button
      >
    </article>
  {:else if page === "Activity"}
    <p>Latest 100 execution decisions · current session</p>
    {#each [...data.audit].reverse() as row}<article>
        <strong>{row.result}</strong> · {row.action ?? "Unmatched"} · {new Date(
          row.time * 1000,
        ).toLocaleString()}<br />{row.actor ?? "Unverified"}
      </article>{:else}<article>No executions yet.</article>{/each}
  {:else}
    <p>
      {page === "Policies"
        ? "Default deny. A deny overrides every matching allow. Use * for a whole segment."
        : "Preview a concrete request against active rules. No network call."}
    </p>
    <article>
      <label>Agent npub<input bind:value={npub} placeholder="npub1…" /></label>
      <div class="grid">
        <label
          >Credential<select bind:value={credential}
            >{#each data.credentials as c}<option value={c.id}
                >{c.id} · {c.action}</option
              >{/each}</select
          ></label
        >
        <label
          >Resource<input
            bind:value={resource}
            placeholder={selected?.action === "github.repo"
              ? "owner/repo"
              : "app"}
          /></label
        >
      </div>
      {#if page === "Policies"}<select aria-label="Decision" bind:value={effect}
          ><option>allow</option><option>deny</option></select
        >
        <button
          disabled={!selected || !resource || !npub}
          onclick={() => {
            draft = [
              ...draft,
              { npub, credential, action: selected!.action, effect, resource },
            ];
            review = null;
          }}>Add to draft</button
        >
      {:else}<button
          class="primary"
          disabled={!selected}
          onclick={() => run(simulate)}>Check access</button
        >{/if}
    </article>
    {#if page === "Policies"}
      <h2>Draft · {draft.length} rules</h2>
      {#each draft as r, j}<section>
          <div>
            <strong>{r.effect}</strong> · {r.credential} · {r.action} · {r.resource}<br
            />{r.npub}
          </div>
          <button
            onclick={() => {
              draft = draft.filter((_, i) => i !== j);
              review = null;
            }}>Remove</button
          >
        </section>{/each}
      <details>
        <summary>Import or copy JSON template</summary><textarea
          aria-label="Template JSON"
          bind:value={template}
          placeholder="Paste rules JSON"
        ></textarea>
        <button
          onclick={() =>
            run(async () => {
              let t = JSON.parse(template);
              if (Object.keys(t).join() !== "rules") throw Error();
              await check(t.rules);
            })}>Review import</button
        >
        <button
          onclick={() => (template = JSON.stringify({ rules: draft }, null, 2))}
          >Show draft JSON</button
        >
      </details>
      <button onclick={() => run(() => check(draft))}>Review replacement</button
      >
      {#if review}<article>
          <h2>Replace all active rules</h2>
          <div class="grid">
            {#each [review.before, review.after] as list, i}<div>
                {i ? "Proposed" : "Current"}
                <pre>{JSON.stringify(list, null, 2)}</pre>
              </div>{/each}
          </div>
          <button class="primary" onclick={() => run(apply)}
            >Activate reviewed rules</button
          >
        </article>{/if}
    {/if}{/if}
</main>

<style>
  :global(body) {
    margin: 0;
    background: #f4f6f3;
    color: #153631;
    font: 15px/1.55 system-ui;
  }
  aside {
    position: fixed;
    inset: 0 auto 0 0;
    width: 166px;
    background: #103932;
    color: white;
    padding: 34px 20px;
  }
  aside strong {
    font-size: 25px;
  }
  b {
    color: #b6ee92;
  }
  small {
    display: block;
    letter-spacing: 2px;
    margin: 52px 8px 12px;
    color: #adcbc5;
  }
  footer {
    position: absolute;
    bottom: 30px;
    color: #b3cdc5;
    font-size: 13px;
  }
  i {
    display: inline-block;
    background: #c6e29f;
    padding: 4px;
    border-radius: 50%;
    margin-right: 6px;
  }
  main {
    margin-left: 206px;
    padding: 24px 5%;
    max-width: 980px;
  }
  header,
  section {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  h1 {
    font-size: 34px;
    letter-spacing: -1px;
  }
  h2 {
    font-size: 19px;
    margin-top: 28px;
  }
  p {
    color: #516763;
  }
  article,
  section,
  details {
    background: white;
    padding: 20px;
    border: 1px solid #d5e2dd;
    border-radius: 14px;
    margin: 12px 0;
    overflow-wrap: anywhere;
  }
  button,
  input,
  textarea,
  select {
    background: white;
    color: inherit;
    font: inherit;
    padding: 10px 14px;
    border-radius: 8px;
    border: 1px solid #cadad4;
    max-width: 100%;
    box-sizing: border-box;
  }
  button,
  summary {
    cursor: pointer;
    font-weight: 600;
  }
  button:hover {
    background: #d3efdb;
  }
  aside button {
    display: block;
    text-align: left;
    background: transparent;
    width: 100%;
    border: none;
    margin-bottom: 6px;
  }
  aside button:hover,
  .active {
    background: #24584d;
    color: #c5fca6;
  }
  .primary {
    background: #10624e;
    color: white;
  }
  .primary:hover {
    background: #084135;
  }
  .danger {
    color: #aa3626;
  }
  button:disabled {
    opacity: 0.5;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
  }
  label {
    display: block;
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 16px;
  }
  input,
  textarea,
  label select {
    width: 100%;
    margin-top: 6px;
    font-weight: 400;
  }
  textarea {
    height: 150px;
  }
  pre,
  textarea {
    white-space: pre-wrap;
    font: 12px/1.6 monospace;
  }
  p[role] {
    padding: 14px;
    background: #d5eddf;
    border-radius: 8px;
  }
</style>
