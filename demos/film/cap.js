// node cap.js stills t,t,..  |  node cap.js film <scale> <gl width> <dir> <from frame> <to frame>
const fs = require("fs"),
  { spawn } = require("child_process"),
  { chromium } = require("playwright");
(async () => {
  const [, , mode, a, gw, dir, f0, f1] = process.argv,
    tl = JSON.parse(fs.readFileSync("timeline.json")),
    sc = mode === "stills" ? 1 : +a;
  const b = await chromium.launch({
      args: [
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--ignore-gpu-blocklist",
        "--allow-file-access-from-files",
      ],
    }),
    p = await b.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: sc });
  p.on("pageerror", (e) => {
    console.error(e);
    process.exit(1);
  });
  p.on("console", (m) => {
    if (m.type() === "error") console.log(m.text().slice(0, 400));
  });
  await p.addInitScript(
    ([t, g]) => {
      window.__TL__ = t;
      window.__GW__ = g;
    },
    [tl, mode === "stills" ? +(gw || 1920) : +gw],
  );
  await p.goto("file://" + __dirname + "/index.html");
  await p.waitForFunction(() => window.ready === true, null, { timeout: 60000 });
  const cdp = await p.context().newCDPSession(p),
    grab = async (q) =>
      Buffer.from(
        (
          await cdp.send("Page.captureScreenshot", {
            format: "jpeg",
            quality: q,
            clip: { x: 0, y: 0, width: 1920, height: 1080, scale: sc },
          })
        ).data,
        "base64",
      );
  if (mode === "stills") {
    for (const t of a.split(",")) {
      const s = Date.now();
      await p.evaluate((x) => renderAt(x), +t);
      fs.writeFileSync(`${process.env.OUT || "s"}/${(+t).toFixed(1).padStart(5, "0")}.jpg`, await grab(92));
      console.log(t, Date.now() - s, "ms");
    }
  } else {
    const out = `${dir}/${String(f0).padStart(5, "0")}.mp4`,
      tmp = out.replace(".mp4", ".part.mp4");
    const ff = spawn(
      "ffmpeg",
      [
        "-y",
        "-v",
        "error",
        "-f",
        "image2pipe",
        "-c:v",
        "mjpeg",
        "-r",
        "30",
        "-i",
        "-",
        "-vf",
        "scale=out_color_matrix=bt709:out_range=tv,format=yuv420p",
        "-c:v",
        "libx264",
        "-preset",
        "fast",
        "-crf",
        "17",
        "-g",
        "60",
        "-threads",
        "2",
        "-colorspace",
        "bt709",
        "-color_primaries",
        "bt709",
        "-color_trc",
        "bt709",
        "-map_metadata",
        "-1",
        tmp,
      ],
      { stdio: ["pipe", "inherit", "inherit"] },
    );
    for (let i = +f0; i < +f1; i++) {
      await p.evaluate((x) => renderAt(x), i / 30);
      const j = await grab(95);
      if (!ff.stdin.write(j)) await new Promise((r) => ff.stdin.once("drain", r));
    }
    ff.stdin.end();
    const c = await new Promise((r) => ff.on("close", r));
    if (c) process.exit(c);
    fs.renameSync(tmp, out);
  }
  await b.close();
})();
