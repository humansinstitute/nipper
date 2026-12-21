<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";
  type Policy = {
    agents: { label: string; npub: string }[];
    templates: {
      id: string;
      label: string;
      executable: string;
      command: string;
      trusted_stdout?: boolean;
    }[];
    rules: {
      npub: string;
      template: string;
      effect: string;
      pattern: string;
    }[];
  };
  type Pins = Record<string, string>;
  type Status = {
    instance: string;
    pins: Pins;
    current: Pins;
    policy: Policy;
    secrets: string[];
    encrypted: boolean;
    audit: { actor: string; action: string; result: string; time: number }[];
  };
  const pages = [
    "Secrets",
    "Agents",
    "Templates",
    "Permissions",
    "Review & import",
    "Simulator",
    "Activity",
  ];
  let page = $state("Secrets"),
    busy = $state(false),
    message = $state(""),
    id = $state(""),
    value = $state(""),
    text = $state(""),
    npub = $state(""),
    template = $state(""),
    args = $state(""),
    result = $state("");
  let draft = $state<Policy>({ agents: [], templates: [], rules: [] });
  let data = $state<Status>({
    instance: "",
    pins: {},
    current: {},
    policy: { agents: [], templates: [], rules: [] },
    secrets: [],
    encrypted: false,
    audit: [],
  });
  let reviewed: {
    before: Policy;
    after: Policy;
    review: string;
    oldPins: Pins;
    pins: Pins;
  } | null = $state(null);
  let affected = $derived(
    data.policy.templates
      .filter((t) =>
        t.command.split(/\s+/).some((w) => w.endsWith("=<" + id + ">")),
      )
      .map((t) => t.id),
  );
  let disabledTools = $derived(
    data.policy.templates
      .filter((t) => !data.pins[t.id] || data.pins[t.id] !== data.current[t.id])
      .map((t) => t.id),
  );
  const pretty = (x: unknown) => JSON.stringify(x, null, 2);
  async function call(op: string, fields: object = {}) {
    return JSON.parse(
      await invoke<string>("manage", {
        body: JSON.stringify({ op, ...fields }),
      }),
    );
  }
  async function perform(fn: () => Promise<void>) {
    if (busy) return;
    busy = true;
    message = "";
    try {
      await fn();
    } catch {
      message =
        "Request declined. Check the service, fields, canonical executable path and references. Review again after changes.";
    } finally {
      busy = false;
    }
  }
  function reset() {
    draft = JSON.parse(pretty(data.policy));
    text = pretty(draft);
    reviewed = null;
    result = "";
    id = value = "";
  }
  async function refresh() {
    data = await call("status");
  }
  async function load() {
    await refresh();
    reset();
    message = "Loaded active policy";
  }
  onMount(() => {
    void perform(async () => {
      await load();
      await invoke("ready");
    });
  });
  function navigate(next: string) {
    if (next === "Review & import" && page !== next) text = pretty(draft);
    if (next !== page) {
      reviewed = null;
      result = message = value = "";
      page = next;
    }
    if (page === "Activity") void perform(refresh);
  }
  function secret(op: string, key: string) {
    void perform(async () => {
      await call(
        op,
        op === "rotate"
          ? { id: key, value, instance: data.instance }
          : op === "put"
            ? { id: key, value }
            : { id: key },
      );
      id = value = "";
      reviewed = null;
      await refresh();
      message = "Secret store updated";
    });
  }
  function review() {
    void perform(async () => {
      reviewed = null;
      reviewed = await call("review", { policy: JSON.parse(text) });
      message = "Review each change before applying";
    });
  }
  function apply() {
    void perform(async () => {
      if (!reviewed) return;
      await call("apply", { policy: reviewed.after, review: reviewed.review });
      await load();
      message = "Policy applied";
    });
  }
  function simulate() {
    result = "";
    void perform(async () => {
      const words = args.trim().startsWith("[")
        ? JSON.parse(args)
        : args.trim()
          ? args.trim().split(/\s+/)
          : [];
      result = (await call("simulate", { npub, template, args: words }))
        .decision;
    });
  }
</script>

<aside>
  <h1>Nipper</h1>
  <small>ACCESS CONTROL · 0.2</small>
  <nav>
    {#each pages as item}<button
        disabled={busy}
        class={{ active: page === item }}
        onclick={() => navigate(item)}>{item}</button
      >{/each}
  </nav>
  <p>
    {data.encrypted ? "Encrypted vault" : "Memory preview · resets on exit"}
  </p>
  <button disabled={busy} onclick={() => perform(load)}
    >Reload & reset draft</button
  >
</aside>
<main>
  <header>
    <h2>{page}</h2>
    {#if page !== "Review & import"}<button
        class="primary"
        disabled={busy}
        onclick={() => navigate("Review & import")}>Review draft →</button
      >{/if}
  </header>
  <p class="warning">
    <strong>Trusted agents and CLIs only. Use disposable credentials.</strong> Same-user
    processes can administer this vault. Broad grants can expose credentials via CLI
    flags, plugins or remote destinations.
  </p>
  {#if disabledTools.length}<p class="warning">
      Unavailable or changed at last refresh · {disabledTools.join(", ")}.
      Verify files before reviewing again.
    </p>{/if}
  {#if message}<p role="status">{message}</p>{/if}
  <fieldset disabled={busy}>
    {#if page === "Secrets"}
      <p>
        Changes take effect immediately across all templates. Remove references
        before deleting a secret.
      </p>
      <section>
        <label>Secret name<input bind:value={id} placeholder="tokenA" /></label>
        <label
          >Secret value<input
            type="password"
            autocomplete="off"
            bind:value
          /></label
        >
        {#if data.secrets.includes(id)}
          <p>
            Rotation affects {affected.join(", ") || "no active templates"}.
            Review these rules before replacing.
          </p>
          <pre>{pretty(
              data.policy.rules.filter((r) => affected.includes(r.template)),
            )}</pre>
        {/if}
        <button
          class="primary"
          disabled={!id || !value}
          onclick={() =>
            secret(data.secrets.includes(id) ? "rotate" : "put", id)}
          >{data.secrets.includes(id)
            ? "Confirm rotation"
            : "Save secret"}</button
        >
      </section>
      {#each data.secrets as key}<section class="row">
          <strong>{key}</strong><button
            onclick={() => {
              id = key;
              value = "";
            }}>Rotate</button
          ><button onclick={() => secret("remove", key)}>Delete</button>
        </section>{/each}
    {:else if page === "Agents"}
      <p>
        Register a public key for each signer. Review and apply to activate
        draft changes.
      </p>
      {#each draft.agents as agent, i}
        <section>
          <label>Display name<input bind:value={agent.label} /></label><label
            >Public key<input
              bind:value={agent.npub}
              placeholder="npub…"
            /></label
          >
          <button
            onclick={() =>
              (draft.agents = draft.agents.filter((_, j) => j !== i))}
            >Remove agent</button
          >
        </section>
      {/each}
      <button
        onclick={() =>
          (draft.agents = [...draft.agents, { label: "", npub: "" }])}
        >+ Add agent</button
      >
    {:else if page === "Templates"}
      <p>
        Use a trusted absolute path with all symlinks resolved. Match its
        filename in the command. Use one * for agent arguments. Only environment
        values accept secret references.
      </p>
      {#each draft.templates as t, i}
        <section>
          <div class="pair">
            <label
              >Name<input
                bind:value={t.label}
                placeholder="CapRover A"
              /></label
            ><label
              >Identifier<input
                bind:value={t.id}
                placeholder="caprover-a"
              /></label
            >
          </div>
          <label
            >Executable<input
              bind:value={t.executable}
              placeholder="/opt/tools/caprover"
            /></label
          >
          <label
            >Command template<input
              bind:value={t.command}
              placeholder="CAPROVER_APP_TOKEN=<tokenA> caprover *"
            /></label
          >
          <label
            ><input type="checkbox" bind:checked={t.trusted_stdout} /> Return trusted
            stdout</label
          >
          {#if t.trusted_stdout}<p class="warning">
              Only exact injected secrets are masked. Encoded, partial and
              derived values may leak. Every authorized agent can read this
              output.
            </p>{/if}
          {#each data.secrets as key}<button
              onclick={() => (t.command += "<" + key + ">")}
              >+ &lt;{key}&gt;</button
            >{/each}
          <button onclick={() => (t.command = t.command.trim() + " *")}
            >+ Arguments</button
          >
          <button
            onclick={() =>
              (draft.templates = draft.templates.filter((_, j) => j !== i))}
            >Remove template</button
          >
        </section>
      {/each}
      <button
        onclick={() =>
          (draft.templates = [
            ...draft.templates,
            { label: "", id: "", executable: "", command: "" },
          ])}>+ Add template</button
      >
    {:else if page === "Permissions"}
      <p>
        Default deny. Any matching deny wins. Use an exact command or a final *
        for zero or more arguments. Only agent arguments are matched.
      </p>
      {#each draft.rules as r, i}
        <section>
          <div class="pair">
            <label
              >Agent<select bind:value={r.npub}
                ><option value="">Choose agent</option
                >{#each draft.agents as a}<option value={a.npub}
                    >{a.label} · {a.npub.slice(-8)}</option
                  >{/each}</select
              ></label
            >
            <label
              >Template<select bind:value={r.template}
                ><option value="">Choose template</option
                >{#each draft.templates as t}<option value={t.id}>{t.id}</option
                  >{/each}</select
              ></label
            >
            <label
              >Pattern<input
                bind:value={r.pattern}
                placeholder="deploy *"
              /></label
            >
            <label
              >Access<select bind:value={r.effect}
                ><option value="deny">Deny</option><option value="allow"
                  >Allow</option
                ></select
              ></label
            >
          </div>
          <button
            onclick={() =>
              (draft.rules = draft.rules.filter((_, j) => j !== i))}
            >Remove rule</button
          >
        </section>
      {/each}
      <button
        onclick={() =>
          (draft.rules = [
            ...draft.rules,
            { npub: "", template: "", pattern: "", effect: "deny" },
          ])}>+ Add permission</button
      >
    {:else if page === "Review & import"}
      <p>
        Replace the complete policy. Paste policy JSON without secret values.
        Unreviewed JSON edits are discarded on leaving this tab.
      </p>
      <label
        >Draft policy<textarea
          bind:value={text}
          oninput={() => (reviewed = null)}
          spellcheck="false"
        ></textarea></label
      >
      <button class="primary" onclick={review}>Validate & review</button>
      {#if reviewed}
        {#if reviewed.after.templates.some((t) => t.trusted_stdout)}<p
            class="warning"
          >
            Trusted stdout enabled. Partial, encoded or derived secrets can leak
            to agents.
          </p>{/if}
        {#if reviewed.after.rules.some((r) => r.effect === "allow" && r.pattern.endsWith("*"))}<p
            class="warning"
          >
            Wildcard grant · the agent can choose additional flags. These may
            redirect credentials or run code. Approve only for a trusted agent
            and reviewed CLI.
          </p>{/if}
        <p>
          Applying approves all proposed executable SHA-256 fingerprints. Verify
          every change. Missing fingerprints disable the corresponding tool.
        </p>
        <div class="pair">
          <div>
            <h3>Active</h3>
            <pre>{pretty(reviewed.oldPins)}
{pretty(reviewed.before)}</pre>
          </div>
          <div>
            <h3>Proposed</h3>
            <pre>{pretty(reviewed.pins)}
{pretty(reviewed.after)}</pre>
          </div>
        </div>
        <button
          onclick={() => {
            if (reviewed) draft = reviewed.after;
            navigate("Templates");
          }}>Edit proposal</button
        >
        <button class="primary" onclick={apply}>Apply reviewed policy</button>
      {/if}
    {:else if page === "Simulator"}
      <p>
        Check active permissions without launching a process. Enter words or a
        JSON string array for arguments containing spaces.
      </p>
      <section oninput={() => (result = "")}>
        <label
          >Agent<select bind:value={npub}
            ><option value="">Choose agent</option
            >{#each data.policy.agents as a}<option value={a.npub}
                >{a.label} · {a.npub.slice(-8)}</option
              >{/each}</select
          ></label
        >
        <label
          >Template<select bind:value={template}
            ><option value="">Choose template</option
            >{#each data.policy.templates as t}<option value={t.id}
                >{t.id}</option
              >{/each}</select
          ></label
        >
        <label
          >Arguments<input
            bind:value={args}
            placeholder="deploy -a web"
          /></label
        >
        <button class="primary" disabled={!npub || !template} onclick={simulate}
          >Simulate</button
        > <strong>{result.toUpperCase()}</strong>
      </section>
    {:else}
      <p>
        Last 100 requests in memory. Arguments and child output are omitted.
      </p>
      <button onclick={() => perform(refresh)}>Refresh</button>
      {#each [...data.audit].reverse() as entry}<section>
          <strong>{entry.result.toUpperCase()} · {entry.action || "—"}</strong>
          · {new Date(entry.time * 1000).toLocaleString()}
          <p>{entry.actor || "Unverified"}</p>
        </section>{/each}
    {/if}
  </fieldset>
</main>

<style>
  input[type="checkbox"] {
    width: auto;
    display: inline;
    margin-right: 6px;
  }
  :global(body) {
    margin: 0;
    font: 14px/1.5 system-ui;
    color: #173235;
    background: #f4f6f4;
  }
  aside {
    position: fixed;
    inset: 0 auto 0 0;
    width: 178px;
    background: #123236;
    color: #edf6f3;
    padding: 24px 18px;
    overflow: auto;
  }
  h1,
  h2 {
    margin: 0;
    font-size: 27px;
    letter-spacing: -1px;
  }
  small {
    color: #97dace;
    letter-spacing: 1px;
  }
  nav {
    margin: 34px 0;
  }
  button,
  input,
  select,
  textarea {
    font: inherit;
    border-radius: 7px;
    border: 1px solid #c6d4d0;
    padding: 9px 12px;
    color: inherit;
    background: white;
    box-sizing: border-box;
  }
  button {
    font-weight: 600;
    cursor: pointer;
    margin: 3px 0;
  }
  button:hover,
  .active {
    background: #d9f1eb;
    color: #153d37;
  }
  button:disabled {
    opacity: 0.5;
    cursor: default;
  }
  aside button {
    width: 100%;
    background: transparent;
    border-color: #416064;
    text-align: left;
  }
  nav button {
    border: none;
  }
  main {
    margin-left: 214px;
    padding: 32px;
    max-width: 940px;
  }
  header,
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .row strong {
    margin-right: auto;
  }
  .warning,
  p[role] {
    padding: 12px 15px;
    background: #fff0ce;
    border-radius: 9px;
  }
  p[role] {
    background: #d5eddf;
  }
  fieldset {
    border: 0;
    margin: 0;
    padding: 0;
    min-width: 0;
  }
  section,
  pre {
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #d9e2de;
    background: white;
    margin: 15px 0;
    overflow-wrap: anywhere;
  }
  .primary {
    background: #086556;
    color: white;
  }
  label {
    display: block;
    font-weight: 600;
    margin-bottom: 14px;
  }
  input,
  select,
  textarea {
    display: block;
    width: 100%;
    font-weight: 400;
    margin-top: 5px;
  }
  .pair {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    column-gap: 14px;
  }
  textarea,
  pre {
    font: 12px/1.6 monospace;
    white-space: pre-wrap;
  }
  textarea {
    height: 260px;
  }
</style>
