# ulat-lwd

A LaserWriter for AppleTalk networks. Macs print to it from the Chooser like any
network LaserWriter, and it turns what they send into PDFs, which it can upload to
an FTP server.

It runs on Linux. Linux no longer has AppleTalk in the kernel, so ulat-lwd does its own,
as macipd does, and shares its AppleTalk code with macipd. It uses Ghostscript to
make the PDFs.

## How Macs print to it

Both the LaserWriter and the AppleTalk ImageWriter drivers print over PAP, the
Printer Access Protocol, not AppleShare. PAP runs on ATP (transactions) and the
Chooser finds printers with NBP. A LaserWriter registers the type `LaserWriter`; an
AppleTalk ImageWriter registers `ImageWriter`.

ulat-lwd is a LaserWriter, because the LaserWriter driver sends PostScript, which
Ghostscript can make into a PDF as it is. The AppleTalk ImageWriter driver sends
ImageWriter II printer codes, which would need an ImageWriter emulator to draw.

ulat-lwd joins AppleTalk one of two ways:

- as an EtherTalk node on an Ethernet interface. An AppleTalk router (TashRouter,
  for example) brings in Macs on other networks, LocalTalk ones included.
- as a node on LocalTalk over UDP, beside Mini vMac and LToUDP bridges.

It registers `<name>:LaserWriter` and answers PAP on that socket. A Mac opens a
connection, and from then on each side asks the other for data when it's ready for
it. The end of a job is marked by an EOF. ulat-lwd takes one job at a time on each
connection and up to four connections at once.

## What it says to the driver

The driver asks the printer questions before it prints, with query jobs. ulat-lwd
doesn't run PostScript to answer them; it reads the queries' DSC comments, as a
spooler does. The LaserWriter 7.0 driver (System 6.0.8) asks three things:

- the fonts (`%%?BeginFontListQuery`): the 35 of a LaserWriter Plus or II, which
  Ghostscript has too
- whether its PatchPrep, "(AppleDict md)" 71 0, is loaded (`%%?BeginProcSetQuery`):
  always "unknown", as netatalk's papd answers it. The driver then loads PatchPrep
  with `exitserver` and puts its procset in each document. (Answering "1" makes
  the driver hang up after the font list.)
- whether we're a spooler (`%%?BeginSpoolerQuery`): no, so the driver sends what it
  would send a printer

The LaserWriter 5.2 driver (System 6.0.3) asks whether Laser Prep, "(AppleDict md)"
68 0, is loaded. It tells only two answers apart from the rest: "0" (not loaded),
after which it sends Laser Prep with `exitserver`, and "2" (another version), after
which it offers to restart the printer. Anything else, "1" or "unknown", and it sends
the document alone, with `%%IncludeProcSet` naming Laser Prep. ulat-lwd says "1" if
it has that Laser Prep and "0" if it doesn't, so the driver sends it the first
time. Any other version of Laser Prep before 71 is answered the same way.

Any other procset query gets "1" if ulat-lwd has that procset, and otherwise the
default its `%%?End...` line names, as does any other query.

LaserWriter 8 also asks for the values of a PPD's keywords (`%%?BeginFeatureQuery`) and
for a few of its own (`%%?BeginQuery`). The PDF printer answers them from ulat's
"AirPrint Color LaserWriter" PPD (`ppd/`), without a duplex unit, so Auto Setup picks that
PPD when it's in the Mac's Printer Descriptions folder.

## Procsets

ulat-lwd keeps procsets by name and version in its state folder's `procsets/`, a
file each; a file's first `%%BeginProcSet:` names it, whatever the file is called.
What a driver loads with `exitserver` goes there, as a printer keeps it until it's
turned off. A procset can also be put there by hand; ulat-lwd reads the folder again
when a Mac connects.

In front of each document go the procsets it names with `%%IncludeProcSet`, each
run by Ghostscript as a file of its own, as a printer would have run it as a job of
its own. If one isn't there, the log says which. What an `exitserver` job leaves
that isn't a procset goes in front of every document.

Laser Prep is Apple's, so it isn't in this repository. To have it there before the
first job from a LaserWriter 5.2 driver, make its file from your copy of Laser
Prep (the Mac file, or MacBinary, AppleDouble, or a bare resource fork):

    scripts/laser-prep.py "Laser Prep" -o AppleDict-md-68-0.ps

and copy that into `procsets/`, owned by the user ulat-lwd runs as.

## What it does with a document

Each document goes to a second thread, so the Mac is done as soon as it has sent
it. Ghostscript makes the PDF (`-dSAFER`, and as another user if set), with the
title, user, and application from the job's `%%Title`, `%%For`, and `%%Creator`. A
third thread uploads it. A PDF stays in the outbox until the upload works, and ulat-lwd
tries again every 30 seconds, in order. Without an FTP server set, PDFs stay in the
outbox.

## File names

The `[ftp] name` setting is a template. The default is

    {count}-{mmdd}-{hhmm}-{title}.pdf

for example `014-1106-0816-aboutmill.pdf`. The fields:

| Field | What |
|---|---|
| `{count}` | how many documents ulat-lwd has printed, kept between runs: 001 on |
| `{date}` | 20261106 |
| `{time}` | 081657, local time |
| `{mmdd}`, `{hhmm}` | 1106 and 0816: the date and time, short |
| `{net}`, `{node}` | the Mac's AppleTalk address, such as 26010 and 21 |
| `{title}` | `%%Title`: usually the document's name |
| `{sender}` | the Mac's own NBP name if it has one; else `{user}`; else net and node |
| `{user}` | `%%For`: the user name in the Mac's Chooser |
| `{app}` | `%%Creator`: the application |
| `{pages}` | the page count from `%%Pages`, if the job gives one |
| `{printer}` | our own name |

Nothing a Mac sends is trusted. Each field becomes one lowercase ASCII word, letters
and digits only, with spaces, punctuation, accented letters, and control characters
dropped; the title is `untitled` if none are left. The template's own text keeps the
same letters and digits plus `-`, `_`, and dots. A name is at most 31 characters with
its `.pdf`, the longest a Mac (HFS) allows, so the files can be copied to a Mac as
they are: the title is shortened to fit. If the server refuses a name, ulat-lwd tries
`name-2.pdf` and so on.

## A folder instead of FTP

With `[printer] folder` set and no FTP server, each PDF goes into that folder under its
file name (`name-2.pdf` and so on if the name is taken). If the folder is one ulat-afpd
shares, `finder_info = yes` gives each PDF Finder info in ulat-afpd's layout
(`.finf/<name>`): type `PDF `, creator `CARO`, so the Finder shows it as an Acrobat
Reader document.

## AirPrint printers

With `[airprint] mirror = yes`, ulat-lwd also finds the AirPrint printers on the network of
`[airprint] interface` and shows each in the Chooser as a LaserWriter under its own name.
`[printer] enabled = no` leaves only those.

It finds them with multicast DNS, asking for `_ipp._tcp` every 30 seconds from a port of
its own, so it publishes nothing and needs no resolver daemon. A printer is kept when its
TXT record says it takes a driverless format (URF, PWG raster or PDF). One that stops
answering for two minutes leaves the Chooser. Printers that take only IPP over TLS are
left out and logged, because ulat has no TLS.

A Mac prints to a mirrored printer as to any LaserWriter, and ulat-lwd behaves as one:

- Its queries are answered from one of two PPDs of ulat's own (`ppd/`): "AirPrint
  LaserWriter", or "AirPrint Color LaserWriter" for a color printer. Auto Setup picks the
  one with the same product, when it's in the Mac's Printer Descriptions folder, and sets
  the duplex unit as the printer has it. The color one says `*ColorDevice: True`, which
  LaserWriter 8.7 shows as a color printer in the Chooser. Both drivers offer Color/Grayscale
  and Black and White with either PPD, and make a Black and White job black and white
  themselves.
- Ghostscript makes the job into PDF, PWG raster or Apple raster, whichever the printer
  takes, and IPP sends it with the paper size, the sides and the color the Mac chose.
  Raster goes at a resolution the printer lists for that format.
- The page prints as on a LaserWriter, at full size with its corner at the paper's corner.
  ulat-lwd sends the paper of the size Ghostscript made the page, and print-scaling none,
  because a printer left to its default of `auto` shrinks a whole page to fit inside its
  margins. LaserWriter 8 sends no paper size when the Mac chose the PPD's default, US
  Letter, so a job that sets none is made at the size in its `%%DocumentMedia`, or else US
  Letter. Ghostscript's own default would be A4. A page of a size the printer has no paper
  for goes without either, and the printer fits it as it can.
- The end of the job goes back to the Mac only when the printer has finished it. Until
  then the status reads "printing", with the page when the printer says which. Out of
  paper, a jam, an open cover or a printer that doesn't answer show as a LaserWriter shows
  them (`PrinterError: out of paper`), in the status and in the job's output.
- A job the printer fails ends with a LaserWriter's own error,
  `%%[ Error: ioerror; OffendingCommand: showpage ]%%`.
- A Mac that cancels, or closes its connection while it waits for the printer, cancels the
  job at the printer. A driver that leaves as soon as it has sent its job, as LaserWriter
  8.3 does, hasn't asked to cancel anything: the job prints, as it would on a LaserWriter.

## Status page

With `[status] listen` set (such as `0.0.0.0:80`), ulat-lwd serves a page in HTML 3.2, so a
Mac's own browser can read it. It shows the printer (its Chooser name, AppleTalk
address, status, and where PDFs go) and every document it has ever taken, newest
first: when, which Mac (its name, AppleTalk address, and user), the title and
application, pages, the size of the PostScript and of the PDF, the file name, and
whether it was uploaded, is waiting, or failed and why.

The record is the state folder's `history`, a line per event, kept for good. Text
from a Mac is defanged before it's kept (control characters become spaces, and it's
cut at 200 characters) and escaped again on the page.

## FTP

ulat-lwd logs in with the user and password set, changes to the folder set (making it
if needed), and stores the file in binary. Passive mode (PASV, or EPSV) is the
default, as most servers need it; active mode (PORT) is there for servers that
don't. In passive mode it connects to the server's own address and takes only the
port from the reply, so a server behind NAT works. Keep the password out of the
settings file with `password_file`, or take it from the environment with
`password = $LWD_FTP_PASSWORD`.

## Running it

    ulat-lwd [-c /etc/ulat/lwd.conf] [-d] [-v]

`conf/lwd.conf` describes each setting. ulat-lwd needs CAP_NET_RAW for EtherTalk,
and CAP_SETUID and CAP_SETGID to run Ghostscript as another user (`[ghostscript]
user`). The image runs it as the user appletalk (548), with CAP_NET_RAW on the
binary, and Ghostscript as the same user. Its state folder
holds the document count, the outbox, the procsets, the last few jobs Ghostscript
couldn't make into a PDF (`failed/`, as the Mac sent them), and the AppleTalk
address it had last. A job put in its `reprint/` is printed again, as if it had just
come from a Mac, within ten seconds, and then removed.

The Dockerfile builds ulat-lwd and an image with Ghostscript and its fonts.

## Testing

    cargo test

tests the protocol parts (ATP, PAP, NBP, the EtherTalk and LToUDP nodes), the
query answers, the file names, and the FTP client against a small server.

`pap` (the library's example, `cargo run --example pap`) is a test client that
prints the way a Mac does:

    pap --ltoudp eth0 --lookup
    pap --ltoudp eth0 --printer "PDF Printer:LaserWriter@*" --status
    pap --ethertalk eth0 job1.ps job2.ps

It finds the printer with NBP, asks its status, opens a connection, sends each file
as a job, and prints what the printer says back.

## On the Mac

Install the LaserWriter driver and Laser Prep that came with the Mac's system
software (System 6.0.8 has LaserWriter 7.0, System 6.0.3 LaserWriter 5.2) in the
System Folder. In the Chooser,
turn AppleTalk on, click LaserWriter, and pick the printer by name.

## License

MIT. See LICENSE.
