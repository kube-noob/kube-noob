# Prompts for a text-to-video model

These scene prompts can be pasted into a text-to-video model, one generation at a time, then cut together. That model
is not how kube-noob renders the videos. The rendered cut is `demos/video/stage/build.sh`: Chromium frames of
`stage.html`, every number filled by running kube-noob, and a Kokoro voice. A generated model invents on-screen
text and exit codes, so the on-screen text and voice-over columns are the captions and voice-over of
`demos/video/stage/videos.json`, word for word (tests/test_video_facts.py compares them). To skip the video model,
render locally with `demos/video/stage/build.sh` (real terminal text; see [README.md](README.md)).

## Before you generate

- **Real terminal text comes from the real recordings.** Video models garble on-screen text, so every scene that
  shows commands asks for a blank, glowing terminal window. Overlay the matching segment of a real recording on it:
  `kube-noob-walkthrough.mp4`, `kube-noob-mcp.mp4` or `kube-noob-sidecar.mp4` (`demos/video/render.sh`).
- **No real logos or people.** Do not ask for the Kubernetes, OpenShift, Red Hat, AWS or Anthropic logos, or for a
  real person's likeness. The prompts use generic shapes instead (pods and clusters are "glowing cubes").
- **Brand look** ([docs/brand/BRAND.md](../docs/brand/BRAND.md)): deep navy background (#050B17 to the brand navy
  #0E2A47), the brand green #43E97B for safe actions, the status red #F87171 only for a destructive command, Inter
  and JetBrains Mono, the rocket mascot from `docs/brand/kube-noob-icon.svg` (upload it as a reference image where
  the tool allows) resting clear of windows and captions, and the end card with kube-noob.com.
- **Format:** 16:9, 3840x2160 master (1920x1080 for the web), 30 fps. Square (1:1) and vertical (9:16) cuts need
  their own layout, not a crop of the 16:9 frame.
- **Numbers:** in braces, filled from the code (`python demos/video/facts.py fill demos/ai-video-prompts.md`); the
  sidecar's come from the transcript recorded on a kind cluster in CI.

## Video 1: launch teaser (30 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 5 s | A dark navy control room at night, one glowing terminal window floating in the center. A red command line appears and the whole room flickers red, like an alarm. Cinematic, shallow depth of field, no readable text. | Your AI ran delete first. | When a pod breaks at two in the morning, the fastest command is delete. |
| 2 | 5 s | The red glow freezes and fades; small glowing cubes (pods) dissolve into dust, suggesting lost evidence. Slow motion, moody. | The evidence is gone. | It's also the one that destroys your evidence. |
| 3 | 7 s | A friendly cartoon rocket with a round window and a smile flies in from the lower left on a green-blue arc of light and stops beside the terminal. Clean 3D illustration style, soft rim light. | kube-noob | Meet kube-noob. There's no AI inside it. |
| 4 | 8 s | Split screen: on the left a chat bubble labelled only with a speech icon, on the right the rocket holding a clipboard with green check marks; a beam connects them. Flat, modern, navy and green palette. | No AI inside. Works with yours. | Your AI does the talking. kube-noob supplies the rules, the read-only steps and the citations. |
| 5 | 5 s | The terminal window turns calm green; three green lines type out (blank text to overlay later). The rocket gives a thumbs up. | uv tool install kube-noob | Free and open source. Get it at kube-noob dot com. |

## Video 2: kube-noob as a sidecar (60 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 8 s | Isometric 3D illustration: a large translucent box (a pod) on a navy grid; inside it two smaller containers side by side, one labelled with a chat icon (the app), one with the rocket mascot. Soft studio lighting. | Your app and kube-noob, one pod | Run kube-noob next to your own app, in the same pod. |
| 2 | 10 s | A short glowing cable loops between the two containers inside the pod only. Outside the pod, other glowing cubes try to reach the rocket and bounce off a transparent shield. | Listens on 127.0.0.1 only | It listens only on localhost, so only the containers in that pod can call it. |
| 3 | 10 s | The pod's outer wall shows a single small door marked with a padlock. One green arrow leaves it for a small DNS sign; red arrows toward the internet and other cluster services fade out before reaching them. | DNS-only egress. No Service, no token. | It makes no outbound calls, so its network policy allows DNS only. kube-noob gets no Service, no Route and no token to manage. |
| 4 | 12 s | Blank glowing terminal window over the isometric scene (overlay the real `kube-noob-sidecar.mp4` segment: audit, rollout, MCP calls, closed port). | Recorded on a cluster that enforces Pod Security restricted | On a test cluster that enforces Pod Security restricted, the app asks it to audit a Deployment and diagnose a crash, over localhost. |
| 5 | 8 s | A small gauge on the rocket's container settles at a low level, green. | {sidecar.peak} MiB peak · {sidecar.limit} MiB limit | In our test cluster it peaked at {sidecar.peak} mebibytes, well under its limit. |
| 6 | 12 s | Pull back to show many pods on the grid, each with a tiny rocket beside its app. | deploy/sidecar/app-with-kube-noob-sidecar.yaml | One example manifest, audited for OpenShift 4.20 and later. Get it at kube-noob dot com. |

## Video 3: kube-noob as tools for Claude (MCP, 60 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 8 s | A laptop on a desk at night, a code editor glowing; a speech bubble rises from the screen. Warm desk lamp, navy room. | Ask in your own words | Ask Claude to review a Deployment for OpenShift 4.22. |
| 2 | 12 s | From the laptop, a thin beam goes to the rocket mascot sitting on the desk next to the laptop (not in the cloud). The rocket flips through a thick rulebook. | Runs on your machine | The kube-noob plugin runs on your machine. Claude calls its tools: audit, fix and diagnose. |
| 3 | 15 s | Blank glowing terminal window (overlay the real `kube-noob-mcp.mp4` segment: tool calls and the score). | {audit.score}/100 · {audit.high} high findings | kube-noob checks the YAML against {rules} rules and returns findings with line numbers and fixes. Same answer every time. |
| 4 | 10 s | A large glowing YAML file fills the frame (overlay the real `kube-noob-mcp.mp4` segment): problem lines light up red one by one, small labels slide in beside them, and a ring gauge counts up to a low score; then the red lines turn green and the gauge climbs. | {audit.score} → {fix.score} after the safe fixes | Each finding lands on its line. The safe fixes take the score from {audit.score} to {fix.score}, and kube-noob lists the {fix.manual} changes that need a person. |
| 5 | 15 s | The speech bubble fills with neat green check marks while the rulebook closes. | Claude explains. kube-noob checks. | Claude explains the result in plain language and cites the rule ids. |
| 6 | 10 s | The laptop's network icon stays dim while the rocket works; a tiny label reads "local". | No AI inside kube-noob | There's no model inside kube-noob, and it makes no network calls of its own. |
| 7 | 6 s | The rocket on the desk waves at the camera; the laptop screen shows two blank command lines (overlay the plugin install commands from the real `kube-noob-mcp.mp4`). | Add it to Claude Code | Add it to Claude Code with two commands. Get it at kube-noob dot com. |

## Video 4: a zero that is not a pass (60 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 6 s | A dark navy control room; one terminal window floats in the centre showing a manifest. A small red padlock icon on one line springs open and the room pulses red once. Cinematic, shallow depth of field, no readable text. | privileged: true, in production. | A privileged container, {scan.replicas} replicas, shipping to production. |
| 2 | 4 s | The pulse settles. The friendly cartoon rocket with a round window flies in from the lower left on a green-blue arc and stops beside the terminal, head tilted as if reading. Clean 3D illustration style, soft rim light. | Now scan it. | So scan it. Here is what kube-noob says. |
| 3 | 8 s | The terminal fills with a calm report; a column of small glowing zeroes runs down its right edge, each one fading to grey as it lands. The rocket does not celebrate. Moody, restrained, navy and green palette. | {scan.findings} findings. Every severity, zero. | {scan.findings} findings. Critical, high, medium, low: every count is zero. |
| 4 | 8 s | The last grey zero lifts out of the column and opens into a thin wireframe box, visibly empty inside, while the boxes around it glow solid green. A green pipeline arrow running left to right stops dead against it and holds. | It names what it did not read. | But the gate does not pass. It names the object nothing read, and exits {scan.exit}. |
| 5 | 9 s | Slow push in on the empty wireframe box; a soft label plate slides under it as if naming it, and the solid green boxes around it dim so only the empty one is lit. | A zero can mean nothing was read. | The container is still privileged. The kind holding it is one kube-noob has no reader for, so its pods were never read. |
| 6 | 8 s | Split screen: on the left a solid green check mark, on the right the same empty wireframe box; a bright line between them refuses to join. The rocket stands on the line, holding a clipboard. | An absence is not a pass. | That is the whole rule. An absence, an unknown, or a shape it does not recognise never reads as a pass, a zero, or complete. |
| 7 | 6 s | The terminal window turns calm green; two green lines type out (blank text to overlay later). The rocket gives a small nod rather than a thumbs up. | Find out what your gate did not read | Find out what your own gate did not read. Get it at kube-noob dot com. |

## Video 5: the walk you can watch (60 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 7 s | A dark navy control room; one terminal window floats in the centre listing a handful of objects, each with a small solid icon. The room pulses red once, as if something is still unanswered. Cinematic, shallow depth of field, no readable text. | Every object is there. Does a request arrive? | An Ingress, a Service, a Deployment, a network policy. Every object is there. Does a request ever reach the pod? |
| 2 | 4 s | The pulse settles. The friendly cartoon rocket with a round window flies in from the lower left on a green-blue arc and stops beside the terminal, head tilted as if reading. Clean 3D illustration style, soft rim light. | Walk the path, hop by hop. | So walk the path. kube-noob grades it hop by hop. |
| 3 | 11 s | A row of round stepping stones joined by a thin rail floats in the dark. A small bright packet of light travels along the rail and each stone it touches turns solid green; the last stone stays grey with a dashed outline, and the packet dims as it reaches it. | {walk.holds} hops hold. {walk.unchecked} not checked. | {walk.holds} hops hold, and each names the rules that read it. The last hop, across the node, no manifest records. It is not checked, and it is not counted as passed. |
| 4 | 10 s | The same row of stones. The first stone flashes red and stays red, a small label plate sliding out beneath it; the packet carries on down the rail and the stones after it still turn green. | BROKEN, with the rule that says so. | Point the Ingress at a retired controller, and that hop is broken. The walk names the rule, still reaches the end, and exits {walk.broken_exit}. |
| 5 | 12 s | The same row of stones. The packet travels over green stones, reaches one that turns amber, and stops dead on it. The stones beyond it stay hollow, grey and dashed; the rail past the amber stone never lights. | Cannot judge. The walk stops. | Now pass one file instead of the whole namespace. The policy hop cannot be judged, so the walk stops there and exits {walk.fragment_exit}. The {walk.unwalked} hops after it are not walked. |
| 6 | 8 s | Split screen: on the left a solid green stone, on the right a hollow dashed one; a bright line between them refuses to join. The rocket stands on the line, holding a clipboard. | A hop nothing read. Not a hop that works. | That is the whole rule. A hop nothing read is never reported as a hop that works. |
| 7 | 6 s | The terminal window turns calm green; two green lines type out (blank text to overlay later). The rocket gives a small nod rather than a thumbs up. | Walk the path your manifests describe | Walk the path your own manifests describe. Get it at kube-noob dot com. |

## Video 6: is this pod contained? (100 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 8 s | A dark navy control room; one terminal window floats in the centre showing a short manifest, a few of its lines glowing. The room pulses red once, as if something inside a cube is already awake. Cinematic, shallow depth of field, no readable text. | Somebody is running code in this pod. | Assume somebody is already running code in this pod. It is privileged, it shares its node's processes, and its token can rewrite roles. |
| 2 | 5 s | The pulse settles. The friendly cartoon rocket with a round window flies in from the lower left on a green-blue arc and stops beside the terminal, head tilted as if reading. Clean 3D illustration style, soft rim light. | Is it contained? | So ask kube-noob the one question that matters. Is it contained? |
| 3 | 14 s | A wide terminal window fills the frame (blank, glowing text to overlay later); behind it one glass cube with several thin red threads leaving it, towards a server rack, a key and the open dark. | {contain.stepup_paths} paths out. {contain.stepup_fields} fields to change. | Not contained. It can step up in the container, onto its node and through its role, and nothing limits its egress. {contain.stepup_paths} paths out, each with the field that closes it. Exit {contain.stepup_exit}. |
| 4 | 14 s | Two glass cubes joined by one thin rail. The left cube is calm green; the right one glows red at its base, where it touches the floor. The left cube's outline flickers from green to amber without anything about it changing. | Only as contained as the pods it can reach. | Lateral movement. This pod holds no token and may call one other pod. That pod shares its node's processes, so this one is not called contained either, and kube-noob names the pod to vouch for. |
| 5 | 12 s | A small stack of paper files slides out of a folder; each one flies to its own slot in a row of reader machines, labels hidden, and the slot lights up as it is read. | --evidence DIR: each file to its own reader. | Now a pod that is contained, and what happened while it ran. Point --evidence at a folder of exports, and each file goes to the reader that reads it, whatever its name. |
| 6 | 14 s | One green cube; four small amber sparks land on it one after another, joined in order by a thin amber thread, and with each one the green fades a step towards amber. Nothing lands that makes it green again. | Evidence can take a verdict away. Never give one. | A command run in it, a Falco alert, its token used from another address, then an AWS role taken. kube-noob reads them as one pod's attack sequence, in order, seen inside it: not contained, and it exits {contain.runtime_exit}. A log that shows nothing never gives one back. |
| 7 | 16 s | The first cube again with its red threads. A thin green blade cuts most of them, two stay red, and a bundle of the rest turns amber instead of disappearing. | {contain.fix_closed} closed. {contain.fix_open} still open. {contain.fix_undetermined} only undetermined. | Back to the first pod, with --fix. kube-noob writes the fixed manifests and reads them again. {contain.fix_closed} paths are closed, {contain.fix_open} are still open, and {contain.fix_undetermined} are only undetermined: the policy it wrote counts only if your network plugin enforces it. |
| 8 | 7 s | Split screen: on the left a solid green cube, on the right the same cube drawn as a hollow dashed outline; a bright line between them refuses to join. The rocket stands on the line, holding a clipboard. | Not shown closed is not closed. | That is the whole rule. A path out nobody showed closed is never counted as closed. |
| 9 | 6 s | The terminal window turns calm green; two green lines type out (blank text to overlay later). The rocket gives a small nod rather than a thumbs up. | Ask it of your own pods | Ask it of your own pods. Get it at kube-noob dot com. |

## Video 7: four lessons, walked hop by hop (129 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 8 s | A dark navy room; one terminal window floats in the centre listing short folders in pairs (blank text to overlay later). Two of each pair glow, one calm green, one faint red. | One bundle that holds. One that breaks. | RBAC. A network policy. An autoscaler. A rollout. Each of these lessons ships two bundles: one that holds, and one that breaks. |
| 2 | 5 s | The friendly cartoon rocket with a round window flies in from the lower left on a green-blue arc and stops beside the terminal, head tilted as if reading. Clean 3D illustration style, soft rim light. | Walk each one, hop by hop. | So walk each one. kube-noob grades every hop, from the real command. |
| 3 | 12 s | A row of round stones on a dark panel joined by a thin rail. A small glowing packet travels left to right; each stone it reaches turns solid green, and the last one stays a hollow, dashed grey outline. | {lessons.rbac.holds} hops hold. {lessons.rbac.unchecked} not checked. | RBAC and ServiceAccounts. {lessons.rbac.holds} hops hold: no token mounted by default, no wildcard, no escalation grant. Only a running API server authorizes the request, so that hop is not checked, and not counted as passed. |
| 4 | 12 s | The same row of stones. A few stones in the middle flash red as the packet passes them; the packet keeps going to the end of the row. A red badge appears in the corner of the panel. | {lessons.rbac.broken} hops BROKEN: {lessons.rbac.rules} | Now give the role every verb on secrets. {lessons.rbac.broken} hops break, the wildcard and the escalation path, each with the rule that says so. Exit {lessons.rbac.broken_exit}. |
| 5 | 12 s | A new, shorter row of stones. The packet travels across; most turn green, a few stay hollow, grey and dashed, and the rail beside them never lights. | {lessons.netpol.holds} hops hold. {lessons.netpol.unchecked} not checked. | A packet meets a NetworkPolicy. {lessons.netpol.holds} hops hold. Whether the network plugin enforces the policy, and what the node does with the packet, no manifest records. Those {lessons.netpol.unchecked} are not checked. |
| 6 | 12 s | The same stones. A few turn red as the packet passes, the packet still reaches the end, a red badge appears in the corner. | {lessons.netpol.broken} hops BROKEN: {lessons.netpol.rules} | Now a policy that selects no pod here, and a rule open to every source. {lessons.netpol.broken} hops break, the walk still reaches the end, and it exits {lessons.netpol.broken_exit}. |
| 7 | 12 s | A longer row of stones. Green ones alternate with hollow, dashed grey ones; the packet passes all of them. | {lessons.scaling.holds} hops hold. {lessons.scaling.unchecked} not checked. | Autoscaling. {lessons.scaling.holds} hops hold. The metrics, the count the autoscaler computes and where each new replica lands happen only in a running cluster: {lessons.scaling.unchecked} hops not checked. |
| 8 | 12 s | The same stones. Several of the green ones turn red as the packet passes; the hollow ones stay hollow. A red badge appears in the corner. | {lessons.scaling.broken} hops BROKEN: {lessons.scaling.rules} | Drop the CPU request, set replicas beside the autoscaler, and leave a floor of one. {lessons.scaling.broken} hops break, each with its rule. Exit {lessons.scaling.broken_exit}. |
| 9 | 12 s | A row of stones along a conveyor; behind the row, a second row of new, brighter stones rises one at a time while the old stones in front sink away, never more than one gap at a time. | {lessons.rollout.holds} hops hold. {lessons.rollout.unchecked} not checked. | Roll out a new version. A rollout is a reconcile loop: the controller watches, sees the new template, and trades old pods for new. {lessons.rollout.holds} hops are in the manifest and hold. The {lessons.rollout.unchecked} no rule reads are not checked, and not counted as passed. |
| 10 | 12 s | The same conveyor. Three of the new stones flash red as they rise; one old stone cracks as it is pulled away too fast. A red badge appears in the corner. | {lessons.rollout.broken} hops BROKEN: {lessons.rollout.rules} | Now pull a tag instead of a digest, probe liveness every second, and set a grace period of zero. {lessons.rollout.broken} hops break, each with its rule. Exit {lessons.rollout.broken_exit}. |
| 11 | 7 s | Split screen: on the left a solid green stone, on the right a hollow dashed one; a bright line between them refuses to join. The rocket stands on the line, holding a clipboard. | Not checked is not passed. | {lessons.count} mechanisms, one rule. A hop nothing read is never reported as a hop that works. |
| 12 | 6 s | The terminal window turns calm green; two green lines type out (blank text to overlay later). The rocket gives a small nod rather than a thumbs up. | Walk a lesson on your own manifests | Pick a lesson and walk it on your own manifests. Get it at kube-noob dot com. |

## Video 8: a quiet sensor is not a pass (59 seconds)

| # | Length | Prompt | On-screen text | Voice-over |
|---|---|---|---|---|
| 1 | 7 s | A dark navy control room; one terminal window floats in the centre, its lines dim and still. The room pulses red once, as if a missing alarm were the alarm. Cinematic, shallow depth of field, no readable text. | A quiet sensor is not a pass. | A Falco rule that never fired, a Tetragon policy that posted nothing, an audit log with no line. None of those is a contained pod. |
| 2 | 6 s | The pulse settles. The friendly cartoon rocket with a round window flies in from the lower left on a green-blue arc and stops beside the terminal, head tilted as if reading. Clean 3D illustration style, soft rim light. | kube-noob runs no sensor. | kube-noob holds no key and never applies a policy. It writes the text. Your Falco or Tetragon watches. You bring the export back. |
| 3 | 9 s | Blank glowing terminal window (overlay the three real tripwire commands). The first line is calm green, the second amber, the third stays dark until a small switch is flipped by hand. | Warn first. Enforce only when asked. | posture tripwires writes Falco rules that warn and never block. With enforce it writes a Tetragon policy that only posts. It writes a policy that kills a process only when you also ask for enforce mode. |
| 4 | 8 s | Three small plates slide in one under another: a green eye, an amber bell, a red stop that stays unlit until a hand turns a key. The rocket does not press the key. | Silence is not an answer. | A contained verdict needs the assumptions a profile accepted, and the export that would take them away. A file that shows nothing is not the third answer. It is no answer. |
| 5 | 12 s | One green glass cube. Four small amber sparks land on it one after another, joined in order by a thin amber thread, and the green fades a step with each one. No spark that is missing lights the cube green again. | What the export showed, in order. | Point sensor events at the export. kube-noob reads the sequence it finds, in order, seen inside the pod, and exits {contain.runtime_exit}. A file that shows nothing never gives that verdict back. |
| 6 | 7 s | Split screen: on the left a solid green cube, on the right the same cube drawn as a hollow dashed outline with a dark, silent sensor beside it; a bright line between them refuses to join. The rocket stands on the line, holding a clipboard. | Not fired is not held. | That is the whole rule. An unfired tripwire, a quiet log and a silent sensor never turn a pod into one that is contained. |
| 7 | 6 s | The terminal window turns calm green; two green lines type out (blank text to overlay later). The rocket gives a small nod rather than a thumbs up. | Ask it of your own exports | Ask it of your own exports. Get it at kube-noob dot com. |
