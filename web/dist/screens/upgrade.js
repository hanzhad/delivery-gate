import { Icon } from "../icons.js";
import { Button, EmptyState, Skeleton } from "../kit.js";
import { bumpBadgeTone, semverBump } from "../semver.js";
import { U } from "../app.js";

let upgradeCache = null;

export function renderUpgrade({ ctx, header, main }) {
  let l = !upgradeCache, d = upgradeCache, err = "", loadSeq = 0;
  let job = null, pollTimer = null, relaunching = false;

  const stopPoll = () => {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  };

  const refresh = () => {
    stopPoll();
    job = null;
    relaunching = false;
    upgradeCache = null;
    d = null;
    load(true);
  };

  const bumpBadge = (bump) => {
    if (!bump || bump === "none") return null;
    const tone = bumpBadgeTone(bump);
    const label = bump.charAt(0).toUpperCase() + bump.slice(1);
    return U.el("span", { className: `dg-badge dg-bump-badge dg-bump--${bump} dg-badge--${tone}` }, label);
  };

  const schedulePoll = () => {
    stopPoll();
    pollTimer = setTimeout(pollStatus, 300);
  };

  const pollStatus = async () => {
    if (!main.isConnected) {
      stopPoll();
      return;
    }
    try {
      const st = await ctx.api("/api/v1/updates/upgrade/status");
      if (!main.isConnected) return;
      job = st;
      draw();
      if (st.state === "running") {
        schedulePoll();
        return;
      }
      if (st.state === "done") {
        const ver = st.latest_version || d?.upgrade?.latest_version || "";
        const caps = await ctx.getCapabilities().catch(() => ({}));
        if (!main.isConnected) return;
        if (caps?.relaunch) {
          relaunching = true;
          job = { ...st, percent: 100, message: "Restarting Delivery Gate..." };
          draw();
          await new Promise((r) => setTimeout(r, 600));
          if (!main.isConnected) return;
          try {
            await ctx.api("/api/v1/app/relaunch", { method: "POST", body: { confirm_owner: true } });
          } catch (e) {
            relaunching = false;
            job = { ...st, state: "error", error: e.message };
            draw();
          }
          return;
        }
        ctx.toast(ver ? `Upgraded to v${ver}.` : "Upgrade complete.");
        refresh();
      }
    } catch (e) {
      if (!main.isConnected) return;
      job = { state: "error", error: e.message };
      draw();
    }
  };

  const startUpgrade = () => {
    ctx.confirmOwner({
      title: "Upgrade",
      subtitle: "Install release.",
      confirmLabel: "Upgrade",
      onConfirm: async () => {
        try {
          let st;
          try {
            st = await ctx.api("/api/v1/updates/upgrade/start", {
              method: "POST",
              body: { confirm_owner: true },
            });
          } catch (startErr) {
            if (!String(startErr?.message || "").includes("404")) throw startErr;
            st = await ctx.api("/api/v1/updates/upgrade", {
              method: "POST",
              body: { confirm_owner: true },
            });
            refresh();
            return;
          }
          job = st.status || st;
          draw();
          if (job.state === "running") schedulePoll();
          else if (job.state === "done") pollStatus();
        } catch (e) {
          job = { state: "error", error: e.message };
          draw();
        }
      },
    });
  };

  const drawProgress = () => {
    if (!job || (job.state !== "running" && job.state !== "done" && !relaunching)) return null;
    const pct = Math.max(0, Math.min(100, Number(job.percent || 0)));
    const ver = job.latest_version || d?.upgrade?.latest_version || "";
    const msg = relaunching
      ? "Restarting Delivery Gate..."
      : job.state === "done"
        ? (ver ? `Upgraded to v${ver}.` : "Upgrade complete.")
        : (job.message || "Upgrading...");
    return U.el("div", { className: "dg-progress-wrap" },
      U.el("div", { className: "dg-progress-meta" },
        U.el("span", {}, msg),
        U.bdg(`${Math.round(pct)}%`, "neutral"),
      ),
      U.el("progress", { className: "dg-progress", max: 100, value: pct }),
    );
  };

  const draw = () => {
    const up = d?.upgrade || {};
    const hasUpgrade = Boolean(d?.upgrade);
    const curVer = up.current_version || "dev";
    const latestVer = up.latest_version || "";
    const bump = up.update_available ? semverBump(curVer, latestVer) : "none";
    const busy = Boolean(relaunching || job?.state === "running");

    U.set(header, U.row(
      U.h1("Upgrade"),
      hasUpgrade ? U.bdg(up.update_available ? `${up.current_version || "dev"} -> ${latestVer || "?"}` : `v${up.current_version || "dev"}`, "secondary") : null,
      hasUpgrade ? U.bdg(up.update_available ? "Update available" : "Up to date", up.update_available ? "secondary" : "primary") : null,
      bumpBadge(bump),
      up.platform ? U.bdg(up.platform) : null,
    ), U.row(
      Button({ label: "Check again", variant: "tonal", icon: "refresh", disabled: busy, onClick: refresh }),
      Button({
        label: up.update_available ? `Upgrade ${latestVer}` : "Upgrade",
        variant: "primary",
        icon: "arrow-up-circle",
        disabled: l || busy,
        onClick: startUpgrade,
      }),
    ));

    if (l) {
      U.set(main, Skeleton({ lines: 4 }));
      return;
    }
    if (err) {
      U.set(main, U.Err(err));
      return;
    }

    const body = hasUpgrade
      ? U.crd("Core binary", U.stk(
        U.div("dg-rb",
          U.row(Icon("arrow-up-circle", { size: 18 }), U.el("strong", {}, `Current version: ${curVer}`)),
          bumpBadge(bump) || U.bdg(up.update_available ? "Update available" : "Up to date", up.update_available ? "secondary" : "primary", up.update_available ? "arrow-up-circle" : "check-circle"),
        ),
        U.div("dg-rb",
          U.sub(up.update_available
            ? `Release check found ${latestVer} for ${up.platform || "this platform"}.`
            : `Release check confirmed v${curVer} is current for ${up.platform || "this platform"}.`),
          latestVer ? U.bdg(`Latest: ${latestVer}`, "neutral") : null,
        ),
        up.platform ? U.sub(`Platform: ${up.platform}`) : null,
        drawProgress(),
      ))
      : EmptyState({
        icon: "arrow-up-circle",
        title: "No upgrade data",
        description: "Run Check again to inspect the latest core release.",
      });

    const jobErr = job?.state === "error" && job?.error ? U.Err(job.error) : null;
    U.set(main, d?.upgrade_error ? U.Err(d.upgrade_error) : null, jobErr, body);
  };

  const load = async (force = false) => {
    const mySeq = ++loadSeq;
    if (!force && d) {
      l = false;
      draw();
    } else {
      l = true;
      err = "";
      draw();
    }
    try {
      const next = await ctx.api("/api/v1/updates");
      if (mySeq !== loadSeq || !main.isConnected) return;
      const unchanged = !force && d && JSON.stringify(next) === JSON.stringify(d);
      d = next;
      upgradeCache = next;
      err = "";
      l = false;
      if (!unchanged) draw();
    } catch (e) {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!d) err = e.message;
      l = false;
      draw();
    }
  };

  load();
}