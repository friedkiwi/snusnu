package server

import (
	"net/http"
	"net/url"
)

// helpPages are the Help menu pages. They are public, so someone can read
// how to set up before registering.
var helpPages = map[string]string{
	"help_setup": `{{define "content"}}<div class="col-lg-9">
<h1>Initial setup for OS/400</h1>
<p>You need an OS/400 system on Ethernet and a Linux machine on the same LAN segment to run the gateway. The gateway, <code>snusnu-router</code>, bridges the OS/400 system's LAN link to this site.</p>

<h2 class="h4 mt-4">1. Register</h2>
<p>Your NETID must match the OS/400 system's local network ID. Check it with <code>DSPNETA</code> (<em>Local network ID</em>). It applies to all your gateways; you can change it later on your profile.</p>

<h2 class="h4 mt-4">2. Onboard a gateway</h2>
<p>Go to <a href="/dashboard">My gateways</a> → <strong>Onboard a local gateway</strong>, and give it a name. You get a token and a configuration file. The token is shown only once, so download the file before leaving the page.</p>

<h2 class="h4 mt-4" id="install">3. Install the router</h2>
<p>Download the binary for your machine from the gateway page. Fill in the two values in the configuration:</p>
<ul>
<li><code>interface</code>: the Linux network interface on the OS/400 system's LAN, for example <code>eth0</code>.</li>
<li><code>guest_mac</code>: the OS/400 system's adapter address. <code>DSPLIND LIND(<var>line</var>)</code> shows it as <em>Local adapter address</em>; write it with colons, for example <code>00:20:35:b5:ea:a9</code>.</li>
</ul>
<pre class="bg-light border rounded p-2"><code>sudo install -m 755 snusnu-router /usr/local/bin/
sudo install -m 600 snusnu-router.toml /etc/
sudo snusnu-router --config /etc/snusnu-router.toml</code></pre>
<p>It needs root (or <code>CAP_NET_RAW</code>) to send raw Ethernet frames. The gateway page shows <strong>Connected</strong> once it is up. To run it as a service:</p>
<pre class="bg-light border rounded p-2"><code>[Unit]
Description=snusnu-router
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/snusnu-router --config /etc/snusnu-router.toml
Restart=on-failure

[Install]
WantedBy=multi-user.target</code></pre>
<p>Save it as <code>/etc/systemd/system/snusnu-router.service</code>, then run <code>sudo systemctl enable --now snusnu-router</code>.</p>
<p><strong>Updating.</strong> My gateways marks a router that runs an old release with an orange <em>Out of date</em> pill. Download the new binary from the gateway page, then:</p>
<pre class="bg-light border rounded p-2"><code>sudo install -m 755 snusnu-router /usr/local/bin/
sudo systemctl restart snusnu-router</code></pre>

<h2 class="h4 mt-4">4. Configure OS/400</h2>
<p>Replace <code>ETHLINE</code> with your Ethernet line description.</p>
<p><strong>Accept calls from other systems.</strong> Without this, nobody else can start a session with you:</p>
<pre class="bg-light border rounded p-2"><code>CHGLINETH LIND(ETHLINE) AUTOCRTCTL(*YES)</code></pre>
<p>If the command refuses because the line is active, vary the line off and on (<code>VRYCFG CFGOBJ(ETHLINE) CFGTYPE(*LIN) STATUS(*OFF)</code>, then <code>*ON</code>). That drops every session on the line, including your own Telnet session if it uses this line.</p>
<p><strong>Link to the concentrator.</strong> This controller connects to <code>SNUSNU.SVC</code>, the concentrator's control point. When it varies on, the router learns your system's name and lists it in the <a href="/directory">global directory</a>:</p>
<pre class="bg-light border rounded p-2"><code>CRTCTLAPPC CTLD(SNUSVC) LINKTYPE(*LAN) SWTLINLST(ETHLINE)
           RMTNETID(SNUSNU) RMTCPNAME(SVC) ADPTADR(02534EFFFFFF)
VRYCFG CFGOBJ(SNUSVC) CFGTYPE(*CTL) STATUS(*ON)</code></pre>
<p>Your system then appears in the directory, and other users can reach it.</p>

<h2 class="h4 mt-4">5. Test the connection</h2>
<p>The concentrator answers APPC connection tests at <code>SNUSNU.PING</code>. Add it to the remote location list and test it:</p>
<pre class="bg-light border rounded p-2"><code>ADDCFGLE TYPE(*APPNRMT)
         APPNRMTE((PING SNUSNU *NETATR SVC SNUSNU *NONE *NO))
VFYAPPCCNN RMTLOCNAME(SNUSNU.PING) PKTLEN(16) NBRITER(1)</code></pre>
<p>If <code>ADDCFGLE</code> says the list does not exist, create it first with <code>CRTCFGL TYPE(*APPNRMT)</code>. A successful test means your system can reach the network.</p>

<h2 class="h4 mt-4">6. Reach another system</h2>
<p>Find the system in the <a href="/directory">global directory</a>. Its page shows its location and network ID.</p>
<p><strong>Let <code>SNUSNU.SVC</code> find it.</strong> If <code>DSPNETA</code> shows APPN node type <code>*ENDNODE</code>, make <code>SNUSNU.SVC</code> your network node server. This needs the <code>SNUSVC</code> controller from step 4 and nothing else per system:</p>
<pre class="bg-light border rounded p-2"><code>CHGNETA NETSERVER((SNUSNU SVC) (*LCLNETID *ANY))
DSPMODSTS DEV(SVC) MODE(CPSVCMG)
STRPASTHR RMTLOCNAME(<var>location</var>) RMTNETID(<var>netid</var>)</code></pre>
<p><code>DSPMODSTS</code> must show mode <code>CPSVCMG</code> as <em>Started</em> within a few seconds. If it says the mode is not found, OS/400 has not taken <code>SNUSNU.SVC</code> as its server. It gives no other message, so check <code>NETSERVER</code> in <code>DSPNETA</code> again.</p>
<p><strong>Without a network node server</strong> (a <code>*NETNODE</code> system, for example): every system has its own LLC address. Create a controller for that address and a remote location entry, then start passthrough. The system's directory page shows these commands with the values filled in:</p>
<pre class="bg-light border rounded p-2"><code>CRTCTLAPPC CTLD(<var>name</var>) LINKTYPE(*LAN) SWTLINLST(ETHLINE)
           RMTNETID(<var>netid</var>) RMTCPNAME(<var>cp</var>) ADPTADR(<var>address</var>)
ADDCFGLE TYPE(*APPNRMT)
         APPNRMTE((<var>location</var> <var>netid</var> *NETATR <var>cp</var> <var>netid</var> *NONE *NO))
STRPASTHR RMTLOCNAME(<var>location</var>) RMTNETID(<var>netid</var>)</code></pre>
<p>Next: <a href="/help/printing">set up printing</a>, or see the <a href="/help/faq">FAQ</a> if something does not connect.</p>
</div>{{end}}`,

	"help_printing": `{{define "content"}}<div class="col-lg-9">
<h1>Printing from OS/400</h1>
<p>The concentrator acts as a 5494 remote workstation controller with one 3812 printer. Anything your OS/400 system prints to it appears under <a href="/prints">Prints</a>, with a preview and a PDF download. Finish the <a href="/help/setup">initial setup</a> first. You need the <code>SNUSVC</code> controller from step 4.</p>

<h2 class="h4 mt-4">1. Allow automatic device creation</h2>
<p><code>WRKSYSVAL QAUTOCFG</code> must be <code>1</code>, so that OS/400 creates the printer device itself.</p>

<h2 class="h4 mt-4">2. Create the 5494 controller</h2>
<pre class="bg-light border rounded p-2"><code>CRTCTLRWS CTLD(SNUPRT) TYPE(5494) MODEL(1) LINKTYPE(*NONE)
          RMTLOCNAME(SVC) RMTNETID(SNUSNU)
VRYCFG CFGOBJ(SNUPRT) CFGTYPE(*CTL) STATUS(*ON)</code></pre>
<p>If your system uses an APPN remote location list, add an entry for <code>SVC</code>:</p>
<pre class="bg-light border rounded p-2"><code>ADDCFGLE TYPE(*APPNRMT) APPNRMTE((SVC SNUSNU *NETATR SVC SNUSNU *NONE *NO))</code></pre>

<h2 class="h4 mt-4">3. Start the mode</h2>
<pre class="bg-light border rounded p-2"><code>STRMOD RMTLOCNAME(SVC) DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)</code></pre>
<p>Do not leave out <code>RMTNETID</code>. Within a few seconds OS/400 creates and varies on printer device <code>SVCPRT01</code>. <code>WRKCFGSTS CFGTYPE(*CTL) CFGD(SNUPRT)</code> shows it as active.</p>

<h2 class="h4 mt-4">4. Start a writer and print</h2>
<pre class="bg-light border rounded p-2"><code>STRPRTWTR DEV(SVCPRT01) FORMTYPE(*ALL *NOMSG) FILESEP(1)
DSPLIB LIB(QGPL) OUTPUT(*PRINT)</code></pre>
<p>When it asks <em>Print 1 separator pages for writer SVCPRT01</em>, reply <kbd>G</kbd>. The separator page gives each print its title, job and spool file name. Without it, prints are listed as <em>Untitled print</em>.</p>
<p>To get an email for each new print, turn it on in <a href="/settings">Settings</a>.</p>

<h2 class="h4 mt-4">Stopping</h2>
<p><code>ENDWTR SVCPRT01</code> stops the writer. <code>ENDMOD RMTLOCNAME(SVC) DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)</code> takes the printer offline until the next <code>STRMOD</code>.</p>

<h2 class="h4 mt-4">If it does not work</h2>
<ul>
<li><strong><code>SNUPRT</code> stays at VARY ON PENDING:</strong> <code>STRMOD</code> has not run, or ran without <code>RMTNETID(SNUSNU)</code>.</li>
<li><strong><em>Mode QRMTWSC already started</em>:</strong> vary <code>SNUSVC</code> off and on, then run <code>STRMOD</code> again.</li>
<li><strong>The writer waits with <em>Device SVCPRT01 not available</em>:</strong> it was started before the device was active. Reply <kbd>R</kbd> once <code>SVCPRT01</code> is active.</li>
<li><strong><code>QSYSOPR</code> keeps getting <code>CPF9357</code>, or varying <code>SNUPRT</code> off takes a minute or more:</strong> try these in order until the printer returns. End any <code>QND5MAIN</code> jobs, vary <code>SNUPRT</code> off and on, vary <code>SNUSVC</code> off and on, then run <code>STRMOD</code> again.</li>
<li><strong>Storage full:</strong> new prints are refused, and OS/400 keeps them on the output queue. Delete old prints, then restart the writer.</li>
</ul>
</div>{{end}}`,

	"help_tn5250": `{{define "content"}}<div class="col-lg-9">
<h1>Connect with TN5250</h1>
<p>Any TN5250 client can sign on to another member's OS/400 system through the concentrator, as a 5250 display station pass-through. You need a snusnu account. The system you connect to must be in the <a href="/directory">global directory</a>.</p>

<h2 class="h4 mt-4">1. Set a Telnet password</h2>
<p>Set a username on your <a href="/profile/edit">profile</a> first. Then open <a href="/settings">Settings</a> → <strong>Telnet password</strong>. Use 8 to 20 letters and digits; case does not matter. It is separate from your web password and works only for TN5250.</p>

<h2 class="h4 mt-4">2. Connect</h2>
{{if or .TN5250Port .TN5250SPort}}<ul>
{{if .TN5250SPort}}<li>Encrypted: <code>{{.TN5250Host}}</code> port <code>{{.TN5250SPort}}</code>, with SSL/TLS turned on in your client.</li>{{end}}
{{if .TN5250Port}}<li>Unencrypted: <code>{{.TN5250Host}}</code> port <code>{{.TN5250Port}}</code>. Your password crosses the network in clear text.</li>{{end}}
</ul>
<p>For example, with tn5250: <code>tn5250 {{if .TN5250SPort}}ssl:{{.TN5250Host}}:{{.TN5250SPort}}{{else}}{{.TN5250Host}}:{{.TN5250Port}}{{end}}</code></p>{{else}}<p>TN5250 is not enabled on this site.</p>{{end}}
<p>Sign on with your snusnu username and Telnet password.</p>

<h2 class="h4 mt-4">3. Pick a system</h2>
<p>The list shows every OS/400 system you can reach. Type its number or its location name (<code>NETID.LU</code>) and press Enter. You then see that system's own sign-on display. Sign on there with a user profile on that system.</p>
<p>To come back to the list, run <code>ENDPASTHR</code> on the remote system, or press System Request and choose option 2. Option 1 shows the remote system&#39;s own System Request menu. F12 on the list logs you out.</p>

<h2 class="h4 mt-4">Let others connect to your system</h2>
<p>Finish the <a href="/help/setup">initial setup</a>, then allow automatic virtual devices:</p>
<pre class="bg-light border rounded p-2"><code>CHGSYSVAL SYSVAL(QAUTOVRT) VALUE(10)</code></pre>
<p><code>QRMTSIGN</code> must not be <code>*REJECT</code>. The shipped value works:</p>
<pre class="bg-light border rounded p-2"><code>CHGSYSVAL SYSVAL(QRMTSIGN) VALUE('*FRCSIGNON')</code></pre>
<p>Everyone always gets your sign-on display; the concentrator never signs on for them. To keep a user out, <a href="/blocks">block</a> them.</p>

<h2 class="h4 mt-4">If it does not work</h2>
<ul>
<li><strong><em>8940 (no virtual device)</em>:</strong> <code>QAUTOVRT</code> on the remote system is 0, or all its virtual devices are in use.</li>
<li><strong><em>cannot be reached</em>:</strong> the remote system's gateway is offline, or its link is down. See the <a href="/help/faq">FAQ</a>.</li>
<li><strong>A system is missing from the list:</strong> it is offline, you blocked its owner, or its owner blocked you.</li>
</ul>
</div>{{end}}`,

	"help_faq": `{{define "content"}}<div class="col-lg-9">
<h1>FAQ</h1>

<h2 class="h5 mt-4">Nobody can start a session with my system</h2>
<p>Look at the gateway log on your gateway's page. If it says <em>XID3 dial: no answer in NullXid</em>, your system ignored the call. Each partner calls from its own LLC address, and OS/400 only answers addresses it has a controller for. Set <code>CHGLINETH LIND(<var>line</var>) AUTOCRTCTL(*YES)</code> so OS/400 creates controllers for new callers. See <a href="/help/setup">setup step 4</a>.</p>

<h2 class="h5 mt-4">My system is not in the global directory</h2>
<ul>
<li>The gateway must show <strong>Connected</strong> on <a href="/dashboard">My gateways</a>.</li>
<li>Your system must have connected at least once. Vary on the <code>SNUSVC</code> controller from setup step 4.</li>
<li>The OS/400 system's local network ID must be your account's NETID. Systems with any other NETID are not published.</li>
<li><code>guest_mac</code> in the router configuration must be the OS/400 system's adapter address, not the Linux machine's.</li>
</ul>

<h2 class="h5 mt-4">The link drops when idle</h2>
<p>This is normal. OS/400 ends an idle LAN link about 30 seconds after the last session ends. Your system stays listed, and the router calls it again when someone wants a session. That only works with <code>AUTOCRTCTL(*YES)</code>. To keep the link up anyway, run <code>CHGCTLAPPC CTLD(SNUSVC) SWTDSC(*NO)</code>.</p>

<h2 class="h5 mt-4">What are the <code>02534E…</code> addresses?</h2>
<p>They stand in for remote systems on your LAN. <code>02534EFFFFFF</code> is always <code>SNUSNU.SVC</code>, the concentrator. Every other system gets its own address when it first appears, and keeps it. The directory shows each address in the form <code>ADPTADR</code> expects.</p>

<h2 class="h5 mt-4">Passthrough says the remote location was not found</h2>
<p>If you use <code>SNUSNU.SVC</code> as network node server (<a href="/help/setup">setup step 6</a>):</p>
<ol>
<li>Run <code>DSPMODSTS DEV(SVC) MODE(CPSVCMG)</code>. It must show the mode as <em>Started</em>.</li>
<li>If the mode is not found, OS/400 has not taken <code>SNUSNU.SVC</code> as its server, and it says nothing about it. Check that <code>DSPNETA</code> shows APPN node type <code>*ENDNODE</code> and <code>SNUSNU SVC</code> under the server list. Then vary <code>SNUSVC</code> off and on.</li>
<li>Check that <code>RMTNETID</code> is the partner's full NETID and that the partner's gateway is connected.</li>
</ol>
<p>Otherwise, open the partner's page in the <a href="/directory">global directory</a> and compare its commands with your controller and remote location entry. <code>RMTNETID</code> must be the partner's full NETID, and the controller must be varied on. The partner's gateway must also be connected.</p>

<h2 class="h5 mt-4">Do I need to list my LUs in the router configuration?</h2>
<p>No. Your system is reachable under its control point name (<code>LCLCPNAME</code>) as soon as its link is up. The router learns other LUs from the sessions that use them.</p>

<h2 class="h5 mt-4">Prints are called <em>Untitled print</em></h2>
<p>The writer was started without separator pages. Start it with <code>FILESEP(1)</code> and reply <kbd>G</kbd> to the separator message. See <a href="/help/printing">Printing</a>.</p>

<h2 class="h5 mt-4">Where can I see what is happening?</h2>
<p>Your gateway's page shows its log. <a href="/flows">Flows</a> lists traffic between you and other users, and <a href="/circuits">SNA circuits</a> lists open and recent sessions.</p>
</div>{{end}}`,
}

func init() {
	for name, page := range helpPages {
		pages[name] = page
	}
}

// helpPage renders a Help page for anyone, with the navigation of a signed-in
// user when there is one.
func (a *App) helpPage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data := map[string]any{}
		if c, err := r.Cookie("snusnu_session"); err == nil {
			if s, err := a.DB.Session(r.Context(), c.Value); err == nil && s.State == "full" {
				if u, err := a.DB.UserByID(r.Context(), s.UserID); err == nil {
					data["User"] = u
					data["CSRF"] = s.CSRF
				}
			}
		}
		if name == "help_tn5250" {
			a.tn5250HelpData(data)
		}
		a.render(w, name, data)
	}
}

// tn5250HelpData adds the host and ports TN5250 clients connect to.
func (a *App) tn5250HelpData(data map[string]any) {
	if a.gateway == nil {
		return
	}
	plain, secure := a.gateway.Ports()
	host := "localhost"
	if u, err := url.Parse(a.Config.Origin); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	data["TN5250Host"] = host
	if plain != 0 {
		data["TN5250Port"] = plain
	}
	if secure != 0 {
		data["TN5250SPort"] = secure
	}
}
