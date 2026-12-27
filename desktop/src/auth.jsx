"use client";
// Our own sign-in form and account page, used by the app and the website. Clerk checks every password and code; nothing here stores them.
// The website keeps a copy in web/lib: run npm run sync in web/ after changing this file.
import { useEffect, useRef, useState } from "react";

const WORDS = {
  form_password_incorrect: "That password isn't right. Try again, or reset it.",
  form_identifier_not_found: "There's no account with that email or username.",
  form_password_pwned: "That password has appeared in a known data leak. Choose a different one.",
  form_code_incorrect: "That code isn't right. Check the newest email.",
  verification_expired: "That code has run out. Send a new one.",
  verification_failed: "Too many wrong codes. Send a new one.",
  too_many_requests: "Too many tries. Wait a minute, then try again.",
  user_locked: "Too many wrong tries. This account is locked for a while.",
  strategy_for_user_invalid: "This account has no password. Use the Google or GitHub button you signed up with.",
  session_reverification_required: "Log out and in again first, then change this.",
  oauth_access_denied: "You closed the sign-in before it finished.",
};
export function explain(err) {
  const e = err?.errors?.[0] || err || {}, field = e.meta?.paramName;
  if (e.code === "form_identifier_exists") return field === "username" ? "That username is taken. Choose another." : "There's already an account with that email. Sign in instead.";
  if (WORDS[e.code]) return WORDS[e.code];
  if (/network|failed to fetch/i.test(`${e.code} ${e.message}`)) return "The sign-in service can't be reached. Check your internet connection.";
  return e.longMessage || e.message || "Something went wrong. Try again.";
}
// What the person has to do next, from the state Clerk gives back.
export function nextStep(kind, r) {
  if (!r) return { step: "start" };
  if (r.status === "complete") return { step: "done", session: r.createdSessionId };
  if (kind === "up") {
    const missing = (r.missingFields || []).filter(f => ["username", "email_address", "password"].includes(f));
    if (missing.length) return { step: "finish", missing };
    return { step: (r.unverifiedFields || []).includes("email_address") ? "confirm" : "stuck" };
  }
  if (r.status === "needs_new_password") return { step: "newpass" };
  if (r.status === "needs_second_factor" || r.status === "needs_client_trust") {
    const f = ["email_code", "totp", "phone_code"].map(s => (r.supportedSecondFactors || []).find(x => x.strategy === s)).find(Boolean);
    return f ? { step: "second", factor: f } : { step: "stuck" };
  }
  return { step: "stuck" };
}

const Mark = { github: <svg viewBox="0 0 24 24" width="19" height="19" fill="currentColor" aria-hidden="true"><path d="M12 1.8a10.4 10.4 0 0 0-3.3 20.3c.5.1.7-.2.7-.5v-1.9c-2.9.6-3.5-1.3-3.5-1.3-.5-1.2-1.2-1.5-1.2-1.5-.9-.7.1-.6.1-.6 1 .1 1.6 1 1.6 1 .9 1.6 2.4 1.1 3 .9.1-.7.4-1.1.7-1.4-2.3-.3-4.7-1.2-4.7-5.2 0-1.1.4-2 1-2.8-.1-.2-.5-1.300.1-2.700 0 0 .9-.3 2.900 1.100a9.800 9.800 0 0 1 5.200 0c2-1.400 2.900-1.100 2.900-1.100.600 1.400.200 2.500.100 2.700.700.800 1.100 1.700 1.100 2.800 0 4-2.400 4.900-4.700 5.200.400.300.700.900.700 1.900v2.800c0 .300.200.600.700.500A10.400 10.400 0 0 0 12 1.800Z" /></svg>,
  google: <svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true"><path fill="#4285f4" d="M22 12.200c0-.700-.100-1.400-.200-2H12v3.900h5.600a4.800 4.800 0 0 1-2.100 3.100v2.600h3.400c2-1.800 3.100-4.500 3.100-7.600Z" /><path fill="#34a853" d="M12 22.300c2.800 0 5.200-.900 6.900-2.500l-3.400-2.600c-.900.600-2.100 1-3.500 1-2.700 0-5-1.800-5.800-4.300H2.700v2.700A10.300 10.300 0 0 0 12 22.300Z" /><path fill="#fbbc05" d="M6.200 13.900a6.200 6.200 0 0 1 0-3.900V7.300H2.700a10.300 10.300 0 0 0 0 9.300l3.500-2.700Z" /><path fill="#ea4335" d="M12 5.700c1.500 0 2.900.500 4 1.600l3-3A10.300 10.300 0 0 0 2.700 7.300L6.200 10c.800-2.500 3.100-4.300 5.800-4.300Z" /></svg> };

function Field({ id, label, side, hint, ...input }) {
  const [shown, setShown] = useState(false), secret = input.type === "password";
  return <div className="field">
    <div className="top"><label htmlFor={id}>{label}</label>{side}</div>
    <div className="box"><input id={id} name={id} required spellCheck="false" autoCapitalize="none" aria-describedby={hint ? id + "-hint" : undefined} {...input} type={secret && shown ? "text" : input.type || "text"} />
      {secret && <button type="button" className="see" onClick={() => setShown(!shown)} aria-label={shown ? "Hide password" : "Show password"}>{shown ? "Hide" : "Show"}</button>}</div>
    {hint && <small id={id + "-hint"}>{hint}</small>}
  </div>;
}

// clerk is null until accounts are switched on: the form then says so and sends nothing.
export function AuthForm({ clerk, mode, onMode, onDone, web = false }) {
  const [view, setView] = useState({ step: "start" }), [busy, setBusy] = useState(false), [error, setError] = useState(""), [note, setNote] = useState("");
  const who = useRef(""), up = mode === "up", least = clerk?.__internal_environment?.userSettings?.passwordSettings?.min_length || 8;
  const go = v => { setError(""); setNote(""); setView(v); };
  const run = async f => { if (busy) return; setBusy(true); setError(""); setNote(""); try { await f(); } catch (e) { if (e?.errors?.[0]?.code === "session_exists") onDone(); else setError(explain(e)); } finally { setBusy(false); } };
  const mail = f => f.prepareEmailAddressVerification({ strategy: "email_code" });
  const second = f => f.strategy === "totp" ? null : clerk.client.signIn.prepareSecondFactor(f.strategy === "email_code" ? { strategy: f.strategy, emailAddressId: f.emailAddressId } : { strategy: f.strategy, phoneNumberId: f.phoneNumberId });
  const follow = async (kind, r) => {
    const n = nextStep(kind, r);
    if (n.step === "done") { await clerk.setActive({ session: n.session }); return onDone(); }
    if (n.step === "stuck") throw { message: "This account needs an extra step that isn't supported here yet." };
    if (n.step === "confirm") { who.current = r.emailAddress; await mail(r); }
    if (n.step === "second") await second(n.factor);
    go({ ...n, kind });
  };
  // Coming back from Google or GitHub on the website, with a username still to choose or a code to type.
  useEffect(() => {
    if (!clerk?.client || !web || location.hash !== "#more") return;
    const { signUp, signIn } = clerk.client; history.replaceState(null, "", location.pathname);
    if (up && signUp.status === "missing_requirements") run(() => follow("up", signUp));
    else if (!up && ["needs_second_factor", "needs_client_trust", "needs_new_password"].includes(signIn.status)) run(() => follow("in", signIn));
  }, []);

  const social = provider => run(async () => {
    if (!clerk) return setNote("Accounts aren't switched on yet.");
    const strategy = "oauth_" + provider, { signIn } = clerk.client;
    if (web) return signIn.authenticateWithRedirect({ strategy, redirectUrl: "/sign-in/callback", redirectUrlComplete: "/account" });
    setNote("Finish in your browser, then come back here.");
    await signIn.authenticateWithRedirect({ strategy, redirectUrl: "/", redirectUrlComplete: "/" });
    if (clerk.session) return onDone();
    const s = clerk.client;                                                        // someone new still has to choose a username
    if (s.signUp.status === "missing_requirements") return follow("up", s.signUp);
    if (s.signIn.firstFactorVerification?.error) throw s.signIn.firstFactorVerification.error;
    return follow("in", s.signIn);
  });
  const submit = e => {
    e.preventDefault(); const d = Object.fromEntries(new FormData(e.currentTarget)), text = n => String(d[n] || "").trim();
    dispatchEvent(new CustomEvent("robot", { detail: "nod" }));
    if (!clerk) return setNote("That wasn't sent. Accounts aren't switched on yet.");
    const { signIn, signUp } = clerk.client, s = view.step;
    run(async () => {
      if (s === "start" && !up) return follow("in", await signIn.create({ strategy: "password", identifier: text("identifier"), password: d.password }));
      if (s === "start") return follow("up", await signUp.create({ username: text("username"), emailAddress: text("email"), password: d.password }));
      if (s === "finish") return follow("up", await signUp.update({ ...(d.username && { username: text("username") }), ...(d.email && { emailAddress: text("email") }), ...(d.password && { password: d.password }) }));
      if (s === "confirm") return follow("up", await signUp.attemptEmailAddressVerification({ code: text("code") }));
      if (s === "second") return follow("in", await signIn.attemptSecondFactor({ strategy: view.factor.strategy, code: text("code") }));
      if (s === "newpass") return follow("in", await signIn.resetPassword({ password: d.password }));
      if (s === "forgot") { who.current = text("identifier"); await signIn.create({ strategy: "reset_password_email_code", identifier: who.current }); return go({ step: "reset" }); }
      if (s === "reset") return follow("in", await signIn.attemptFirstFactor({ strategy: "reset_password_email_code", code: text("code"), password: d.password }));
    });
  };
  const again = () => run(async () => {
    const { signIn, signUp } = clerk.client;
    if (view.step === "confirm") await mail(signUp); else if (view.step === "second") await second(view.factor); else await signIn.create({ strategy: "reset_password_email_code", identifier: who.current });
    setNote("A new code is on its way.");
  });

  const s = view.step, needs = f => view.missing?.includes(f), sent = s === "confirm" || s === "reset" || s === "second" && view.factor.strategy !== "totp";
  const [title, sub, button] = {
    start: up ? ["Create your account", "The free version works without one. You need an account for Pro.", "Create account"] : ["Welcome back", "Sign in to HACKSMITH.", "Sign in"],
    finish: ["One last thing", "Choose how you'll appear in HACKSMITH.", "Finish"],
    confirm: ["Check your email", `We sent a code to ${who.current || "your email"}.`, "Confirm"],
    second: ["Confirm it's you", view.factor?.strategy === "totp" ? "Type the code from your authenticator app." : view.factor?.strategy === "phone_code" ? "We sent a code to your phone." : "This is a new device, so we sent a code to your email.", "Continue"],
    newpass: ["Choose a new password", "Your old one isn't safe to use anymore.", "Save and sign in"],
    forgot: ["Reset your password", "We'll email you a code.", "Send the code"],
    reset: ["Check your email", "If that account exists, a code is on its way.", "Save and sign in"],
  }[s];
  const code = <Field id="code" label="Code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} autoFocus placeholder="123456" />;
  const fresh = <Field id="password" type="password" label={s === "start" || needs("password") ? "Password" : "New password"} autoComplete="new-password" minLength={least} hint={`At least ${least} characters. A few random words work well.`} />;
  return <div className="auth" key={mode + s}><style>{CSS}</style>
    <h1>{title}</h1><p className="sub">{sub}</p>
    {s === "start" && <><div className="social"><button type="button" disabled={busy} onClick={() => social("google")}>{Mark.google}Google</button><button type="button" disabled={busy} onClick={() => social("github")}>{Mark.github}GitHub</button></div><div className="or">or</div></>}
    <form onSubmit={submit}>
      {s === "start" && !up && <><Field id="identifier" label="Email or username" autoComplete="username" placeholder="you@example.com" />
        <Field id="password" type="password" label="Password" autoComplete="current-password" side={clerk && <button type="button" className="link" onClick={() => go({ step: "forgot" })}>Forgot it?</button>} /></>}
      {(s === "start" && up || needs("username")) && <Field id="username" label="Username" autoComplete="username" placeholder="maya" />}
      {(s === "start" && up || needs("email_address")) && <Field id="email" type="email" label="Email" autoComplete="email" placeholder="you@example.com" />}
      {(s === "start" && up || needs("password")) && fresh}
      {s === "forgot" && <Field id="identifier" label="Email or username" autoComplete="username" autoFocus placeholder="you@example.com" />}
      {(s === "confirm" || s === "second" || s === "reset") && code}
      {(s === "reset" || s === "newpass") && fresh}
      <div id="clerk-captcha" />
      <button className="go" disabled={busy}>{busy ? "One moment" : button}</button>
    </form>
    <p className="say" role="alert">{error}</p>
    <p className="note" role="status">{note || (!clerk ? "Accounts aren't switched on yet. Nothing you type here is sent or saved." : "")}</p>
    <p className="swap">{s === "start" ? <>{up ? "Already have an account?" : "New here?"} <button type="button" className="link" onClick={() => onMode(up ? "in" : "up")}>{up ? "Sign in" : "Create an account"}</button></>
      : <>{sent && <button type="button" className="link" disabled={busy} onClick={again}>Send a new code</button>}<button type="button" className="link" onClick={() => go({ step: "start" })}>Go back</button></>}</p>
  </div>;
}

export function Profile({ clerk, user, plan, onPlan, outTo }) {
  const [edit, setEdit] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState(""), [note, setNote] = useState("");
  const name = user.fullName || user.username || "Your account", mail = user.primaryEmailAddress?.emailAddress || "", with_ = [...(user.externalAccounts || []).map(a => a.provider === "github" ? "GitHub" : a.provider === "google" ? "Google" : a.provider), ...(user.passwordEnabled ? ["Password"] : [])].join(", ");
  const run = async f => { setBusy(true); setError(""); setNote(""); try { await f(); } catch (e) { setError(explain(e)); } finally { setBusy(false); } };
  const open = v => { setError(""); setNote(""); setEdit(edit === v ? "" : v); };
  const save = e => {
    e.preventDefault(); const d = Object.fromEntries(new FormData(e.currentTarget));
    run(async () => {
      if (edit === "name") await user.update({ firstName: d.first.trim(), lastName: d.last.trim() });
      if (edit === "username") await user.update({ username: d.username.trim() });
      if (edit === "password") await user.updatePassword({ ...(user.passwordEnabled && { currentPassword: d.current }), newPassword: d.password, signOutOfOtherSessions: true });
      setNote(edit === "password" ? "Your password is changed." : "Saved."); setEdit("");
    });
  };
  const least = clerk.__internal_environment?.userSettings?.passwordSettings?.min_length || 8;
  const row = (label, value, key, action, fields) => <div className="line"><div className="pair"><div><span>{label}</span><b>{value}</b></div>{key && <button type="button" onClick={() => open(key)} aria-expanded={edit === key}>{edit === key ? "Cancel" : action}</button>}</div>
    {key && edit === key && <form onSubmit={save}>{fields}<button className="go" disabled={busy}>{busy ? "Saving" : "Save"}</button></form>}</div>;
  return <div className="auth me"><style>{CSS}</style>
    <div className="who">{user.hasImage ? <img src={user.imageUrl} alt="" width="72" height="72" /> : <div className="letter" aria-hidden="true">{name[0].toUpperCase()}</div>}
      <div><h1>{name}</h1><p className="sub">{mail}</p></div></div>
    <div className="lines">
      {row("Name", user.fullName || "Not added", "name", user.fullName ? "Change" : "Add", <><Field id="first" label="First name" autoComplete="given-name" autoCapitalize="words" defaultValue={user.firstName || ""} autoFocus /><Field id="last" label="Last name" autoComplete="family-name" autoCapitalize="words" required={false} defaultValue={user.lastName || ""} /></>)}
      {row("Username", user.username || "Not added", "username", user.username ? "Change" : "Add", <Field id="username" label="Username" autoComplete="username" defaultValue={user.username || ""} autoFocus />)}
      {row("Email", mail || "Not added")}
      {row("You sign in with", with_ || "Email", "password", user.passwordEnabled ? "Change password" : "Add a password", <>{user.passwordEnabled && <Field id="current" type="password" label="Current password" autoComplete="current-password" autoFocus />}<Field id="password" type="password" label="New password" autoComplete="new-password" minLength={least} hint={`At least ${least} characters. This logs you out on other devices.`} /></>)}
      <div className="line"><div className="pair"><div><span>Plan</span><b>{plan === "pro" ? "Pro" : plan === "free" ? "Free" : "HACKSMITH"}</b></div><button type="button" onClick={onPlan}>{plan === "free" ? "See Pro" : "See plans"}</button></div></div>
    </div>
    <p className="say" role="alert">{error}</p><p className="note" role="status">{note}</p>
    <button type="button" className="out" disabled={busy} onClick={() => run(async () => { await clerk.signOut(outTo ? { redirectUrl: outTo } : undefined); })}>Log out</button>
  </div>;
}

const AROUND = [["shield", "ok"], ["key", "look"], ["globe", "ok"], ["bug", "look"]].map(([model, state], i) => ({ id: `m${i}`, model, state, name: "", said: "" }));
// The same robot as on the app's front page. It watches the field being filled in, and covers its eyes for a password.
export function Robot({ say }) {
  const host = useRef(null), stage = useRef(null), [hiding, setHiding] = useState(false), [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true, timer; const at = host.current, act = e => stage.current?.act(e.detail);
    import(/* turbopackIgnore: true */ "/stage.js").then(m => {
      if (!live) return;
      const s = stage.current = m.createStage(at, document.createElement("div"), () => s.poke(), undefined, true);
      s.show(AROUND, true); s.act("wave"); at.classList.add("on");
      timer = setInterval(() => {
        const f = document.activeElement, typing = f?.tagName === "INPUT" && f.closest(".auth"), secret = !!typing && f.type === "password";
        s.mood(secret ? "hide" : ""); setHiding(secret);
        if (typing && !secret) { const r = f.getBoundingClientRect(); s.watch(r.left + Math.min(r.width, 20 + f.value.length * 9), r.top + r.height / 2); }
      }, 120);
    }).catch(e => { console.error(e); setFailed(true); });
    addEventListener("robot", act);
    return () => { live = false; clearInterval(timer); removeEventListener("robot", act); stage.current?.stop(); stage.current = null; };
  }, []);
  useEffect(() => { stage.current?.act("hop"); }, [say]);
  return <aside className={failed ? "robot flat" : "robot"}><div ref={host} className="robot-stage" /><p aria-hidden="true">{hiding ? "I'm not looking." : say}</p></aside>;
}

const CSS = `
.auth{width:100%;max-width:400px;font-size:16px;line-height:1.5;text-align:left;animation:auth-in .4s cubic-bezier(.2,.8,.2,1)}@keyframes auth-in{from{opacity:0;transform:translateY(10px)}}
.auth h1{margin:0;font-size:34px;line-height:1.15;font-weight:600;letter-spacing:-.035em;max-width:none}.auth p{margin:0}.auth .sub{margin-top:10px;color:var(--dim)}
.auth form{display:grid;gap:16px;justify-items:stretch;width:100%;max-width:none}.auth .field{display:block;width:100%}.auth #clerk-captcha:empty{display:none}.auth .top{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:6px}.auth label{font-size:15px;font-weight:500}
.auth .field .box{position:relative}.auth .field .box input{display:block;width:100%;height:48px;margin:0;padding:0 16px;border:1px solid var(--line);border-radius:12px;background:var(--bg);color:var(--ink);font:inherit;transition:border-color .18s,box-shadow .18s}
.auth .field .box input[type=password],.auth .field .box input:has(+.see){padding-right:72px}.auth .field .box input::placeholder{color:var(--dim);opacity:.75}.auth .field .box input:hover{border-color:var(--dim)}.auth .field .box input:focus{outline:0;border-color:var(--ink);box-shadow:0 0 0 1px var(--ink)}
.auth small{display:block;margin-top:6px;color:var(--dim);font-size:14px}
.auth button{font:inherit;cursor:pointer;transition:background .18s,border-color .18s,opacity .18s}.auth button:disabled{opacity:.55;cursor:default}
.auth .see{position:absolute;top:6px;right:6px;height:36px;padding:0 12px;border:0;border-radius:8px;background:none;color:var(--dim);font-size:15px}.auth .see:hover{background:var(--soft);color:var(--ink)}
.auth .go,.auth .out{width:100%;height:48px;padding:0;border-radius:999px;font-weight:500}.auth .go{margin-top:4px;border:1px solid var(--ink);background:var(--ink);color:var(--bg)}.auth .go:hover:not(:disabled){opacity:.86}
.auth .social{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:28px}.auth .social button,.auth .out,.auth .pair button{border:1px solid var(--line);background:var(--bg);color:var(--ink)}.auth .social button{display:flex;align-items:center;justify-content:center;gap:10px;height:48px;padding:0;border-radius:999px;font-weight:500}
.auth .social button:hover:not(:disabled),.auth .out:hover:not(:disabled),.auth .pair button:hover{border-color:var(--ink)}
.auth .or{display:flex;align-items:center;gap:14px;margin:20px 0 14px;color:var(--dim);font-size:14px}.auth .or::before,.auth .or::after{content:"";flex:1;height:1px;background:var(--line)}.auth .sub+form{margin-top:28px}
.auth .link{padding:0;border:0;border-radius:4px;background:none;color:var(--ink);font-weight:500;text-decoration:underline;text-underline-offset:3px}.auth .top .link{color:var(--dim);font-size:14px;font-weight:400}.auth .link:hover{opacity:.7}
.auth .say{margin-top:16px;padding:11px 16px;border-radius:12px;background:var(--soft);color:var(--CONFIRMED);font-size:15px}.auth .note{margin-top:16px;color:var(--dim);font-size:15px;text-align:center}.auth .say:empty,.auth .note:empty{display:none}
.auth .swap{display:flex;flex-wrap:wrap;justify-content:center;gap:6px 18px;margin-top:22px;color:var(--dim)}.auth .swap:has(.link:only-child){gap:6px}
.auth.me{max-width:560px}.auth .who{display:flex;align-items:center;gap:20px}.auth .who>div:last-child{min-width:0}.auth .who h1,.auth .who .sub{overflow-wrap:anywhere}.auth .who .sub{margin-top:4px}
.auth .who img,.auth .letter{flex:none;width:72px;height:72px;border-radius:50%;object-fit:cover}.auth .letter{display:grid;place-items:center;background:var(--acc);color:#121212;font-size:30px;font-weight:600}
.auth .lines{margin-top:32px;border:1px solid var(--line);border-radius:20px;overflow:hidden}.auth .line{padding:16px 20px}.auth .line+.line{border-top:1px solid var(--line)}.auth .pair{display:flex;align-items:center;justify-content:space-between;gap:16px}.auth .pair>div{min-width:0}
.auth .pair span{display:block;color:var(--dim);font-size:14px}.auth .pair b{display:block;font-weight:500;overflow-wrap:anywhere}.auth .pair button{flex:none;padding:7px 16px;border-radius:999px;font-size:15px}.auth .line form{margin-top:16px;animation:auth-in .3s}
.auth .out{margin-top:20px}@media (max-width:760px){.auth h1{font-size:29px}.auth .who{gap:14px}.auth .who h1{font-size:24px}.auth .who img,.auth .letter{width:56px;height:56px;font-size:24px}}
@media (prefers-reduced-motion:reduce){.auth,.auth *{animation:none!important;transition:none!important}}`;
