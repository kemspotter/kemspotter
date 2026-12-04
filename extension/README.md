# kemspotter in the browser

A Chrome extension that says whether the site in the current tab offers a
post-quantum key exchange. It shows the grade, the key exchange the site
agreed to, and a link to the full result.

It works in Chrome and in browsers built on it, such as Edge and Brave, from
version 116.

## What it does, and what it sends

A browser extension cannot send the hand-built hellos the check is made of.
So the extension does not run the check. It asks a kemspotter checker
(`kemspotter --serve`) about a site and shows the answer. Unless you give it
another, that is the checker this project runs, at
<https://checker.kemspotter.com/>.

- **On a click.** Press the toolbar button, then **Check this site**. The
  name of the site in that tab is sent to the checker. Nothing happens until
  you press it.
- **For every site, if you turn it on.** The switch **Check every site I
  visit** is off when the extension is installed. Turned on, the extension
  sends the name of each https site you open and puts the grade on the
  toolbar button. Turn it off and it stops at once.

The one thing that leaves the browser is a site's name, such as
`www.example.com`. The path of a page, its contents, cookies and anything
typed into it are never read and never sent. Names that belong to one machine
or one network (`localhost`, a bare address, names ending in `.local`,
`.internal`, `.corp` and the like) are never sent. With the switch on, a name
inside a company network that looks like a public name is sent like any
other, and the popup says so beside the switch.

The checker keeps what the program keeps for any visitor: nothing on disk,
and no log of requests. The one at checker.kemspotter.com is served through
Cloudflare, which keeps its own records of the requests it passes on, as it
does for any site it serves.

## What it asks the browser for

| Permission | When | Why |
|---|---|---|
| `activeTab` | at install | to read the address of the tab whose button you pressed |
| `storage` | at install | to remember the checker's address and the switch |
| `https://checker.kemspotter.com/*` | at install | to ask the project's checker |
| another checker's address | when you save one | to send the question there instead |
| `tabs` | when the switch is turned on | to see which site each tab is on |

`tabs` is handed back when the switch is turned off. The extension puts no
script into any page.

## Install it from the source

The extension is not in the Chrome Web Store. It is loaded from this folder.

1. Download the repository. On its GitHub page choose **Code**, then
   **Download ZIP**, and unpack the file. Or clone it:

   ```sh
   git clone https://github.com/kemspotter/kemspotter.git
   ```

2. Open `chrome://extensions` in Chrome.
3. Turn on **Developer mode**, at the top right.
4. Choose **Load unpacked** and pick the `extension` folder inside the
   repository.
5. Pin it. Press the puzzle piece in the toolbar, then the pin beside
   kemspotter.

## Its checker

The extension asks <https://checker.kemspotter.com/>, the checker this
project runs, so it works as soon as it is loaded. Any other kemspotter
checker will do as well. To run one on your own machine:

```sh
kemspotter --serve 127.0.0.1:8080
```

Then open **Settings** in the popup, give it `http://127.0.0.1:8080/` and
press **Save**. Chrome asks once whether the extension may reach that
address. The address has to be `https`, except on your own machine.

## Before publishing a build

A build that asks another checker by default changes two things together:
`KS.DEFAULT_ADDRESS` in `shared.js`, and the one entry under
`host_permissions` in `manifest.json`. `go test` fails if they disagree. A
build meant for a store should also say in its listing what the section
above says about what is sent, and link to a privacy policy that says the
same.

## Check it

```sh
node extension/selftest.js
```

runs the parts that need no browser: which names are sent and which are
not, what the checker's address may be, the wording of each verdict, how long
an answer is kept, and the pacing of automatic checks. `go test` holds the
manifest to the program's version and to the permissions listed above.
