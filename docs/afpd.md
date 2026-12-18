# ulat-afpd

An AppleShare server. Any Mac that can see its zone, on LocalTalk or EtherTalk,
finds it in the Chooser and mounts its volumes as a guest. A Mac Plus on System 6.0.8
with AppleShare 2.0.2 works as well as a Quadra on Mac OS 9.

- **AFP 1.1, 2.0 and 2.1** over ASP over ATP. 1.1 is what System 6's AppleShare
  client speaks.
- **Read-only volumes**, normally. Browse, Get Info, open and read both forks.
  Anything that would change a volume (create, write, delete, rename, set
  attributes...) is refused.
- **Writable volumes**, as an option (`writable = yes`, below).
- **Guest only** ("No User Authent").
- **Volumes are host folders** in Basilisk II's "Unix volume" layout: a file's data
  fork is the file, its resource fork is `.rsrc/<name>`, its Finder info is
  `.finf/<name>` (folders' too). Folders already shared with Basilisk work unchanged;
  files without Finder info get a type and creator from their extension. A ':' in a
  host name is '/' on the Mac; names are Mac Roman, at most 31 bytes.
- **Desktop database.** The Finder asks a server for application icons and for which
  application opens a creator's documents. ulat-afpd reads both from the BNDL, FREF
  and icon resources of the applications on the volume (scanned when a Mac opens the
  database, and again after a minute). Without GetAPPL's answer a Finder reads each
  application's whole bundle over the network and tries to store every icon.

## Settings

    [server]
    name = Files            # the Chooser name
    local_only = no         # yes: answer only Macs on this network (below)

    [volume]                # one section per volume
    name = Software         # up to 27 characters
    path = /srv/files
    icon = /etc/ulat/software.rsrc   # optional: the volume's icon
    writable = no           # yes: Macs may change it (below)

A volume's icon is a resource file (a plain file, resource fork format) with an icon
family as ID -16455, the ID the Finder uses for custom icons: `ICN#` (black and
white, with its mask) at least, and `icl4`, `icl8`, `ics#`, `ics4`, `ics8` for colour
and small icons. The Mac sees it the way the Finder stores a custom icon: an
invisible file `Icon\r` in the volume's root with those resources, and the root's
has-custom-icon flag. System 7 and later show it; System 6 shows the usual
AppleShare volume icon. The server checks the file has an `ICN#` -16455 when it
starts.

plus the common sections (`[appletalk]`, `[status]`, `[log]`, `[daemon]`); see
`conf/afpd.conf`. It answers on DDP sockets 251 (sessions open there; the name is
registered on it) and 252 (each session's commands), on every link at once.

## Writable volumes

With `writable = yes` a volume is read/write for every guest. The Finders of System 7
and Mac OS 9 copy files and folders to and from it, applications open and save
documents on it, and an application on it can be launched from it. It is a guest
volume: anyone who can reach the server can change it (see `local_only`).

Changes keep the Basilisk II layout: the data fork is the file, the resource fork
`.rsrc/<name>`, the Finder info `.finf/<name>`. Renames, moves and deletes take a
file's `.rsrc` and `.finf` entries with it. Names map as they do when reading (':'
on the host is '/' on the Mac, Mac Roman, at most 31 bytes); a Mac name the host
couldn't show or keep (empty, with ':', or starting with '.') is refused.

| Call | What it does |
|---|---|
| CreateFile, CreateDir | an empty file, a folder; a hard CreateFile empties an existing file that isn't open |
| OpenFork to write, Write, SetForkParms, Flush, FlushFork | write either fork (the resource fork's file is made when first opened to write); set a fork's length |
| Delete | a file with both forks and its Finder info; a folder only if empty. A folder whose only contents are a host user's hidden (dot) files stays, and reports "not empty" |
| Rename, MoveAndRename | within the volume, with the `.rsrc`/`.finf` entries; IDs follow; a change of case alone is a rename |
| SetFileParms, SetDirParms, SetFileDirParms | Finder info; the invisible attribute (a Finder flag); a file's lock (no write permission on the host when locked, so a host user sees it too); the modification date. Creation and backup dates have nowhere to go in the layout and are accepted unchanged |
| ExchangeFiles | swaps two files' forks (applications' safe saves); names, IDs, Finder info and comments stay |
| CopyFile | a server-side copy of a file, both forks and Finder info, from any volume into a writable one |
| ByteRangeLock | locks and unlocks ranges; reads and writes of another fork's locked range fail |
| SetVolParms | the backup date |
| AddIcon, AddAPPL, RemoveAPPL, AddComment, GetComment, RemoveComment | the desktop database: kept in a file per volume in the state folder, not on the volume. Comments and applications follow renames and go with deletes |

Open forks belong to the server, not to one Mac's session, so deny modes and locks
hold between Macs: a file one Mac has open denying writes can't be opened to write
by another, an open file can't be deleted, and a session's forks and locks go when
it ends.

On the host:

- Everything is done as the server's user. A file it makes is mode 0664 and a
  folder 02775, so a host user in the volume folder's group can change them as well.
  Give the folder that group and the set-group-ID bit (`chgrp appletalk /srv/files;
  chmod 2775 /srv/files`) and put the host users who copy files in (scp, a shell) in
  the group; what they add then belongs to the group too.
- What a host user adds or removes shows up the next time a Mac looks at the folder
  (its window refreshes, or it is opened again). A file without `.finf` gets a type
  and creator from its extension, as on read-only volumes.
- No path leaves the volume's folder: names that climb are refused, and a symbolic
  link is followed only if it stays inside the folder (also for `.rsrc` and `.finf`,
  and for a link to something that doesn't exist yet).
- A writable volume lists `Network Trash Folder`, `Temporary Items` and
  `TheVolumeSettingsFolder` in its root (a read-only one leaves them out), because
  the Finder and applications make and use them there (the Trash, safe saves). The
  server reports them invisible unless their Finder info says otherwise, so the Mac
  doesn't show them.
- Paths are HFS paths with NUL for ':': after CreateDir the Finder asks for the new
  folder's parent as "::" from it, which the server resolves as the Mac means.
- Not kept: creation dates, the backup and copy-protect attributes, folder locks,
  owner and group (there is one user, the guest). AFP 2's fork size limit, 2 GB,
  applies.

GetVolParms reports a writable volume's bytes free and total from statvfs (both the
32-bit values, capped at 2 GB, and AFP 2.1's 64-bit ones); a read-only volume reports
none free.

## Answering only this network (`local_only`)

By default the server answers any Mac that can reach it, through routers too. With
`local_only = yes` under `[server]` it answers only Macs on the network of the link
a request arrives on: on EtherTalk the network range the node learned from the
router (ZIP GetNetInfo), on LToUDP the network number it heard in RTMP. On a network
without a router, that is the startup range on EtherTalk and network 0 on LToUDP. It ignores
NBP lookups whose asker is on another network (so it isn't in other networks'
Choosers) and ASP/ATP datagrams that a router forwarded (any hop count, or a source
network outside the range).

Use it where the AppleTalk network has a router to other networks, such as an AURP
link to GlobalTalk, and a volume must be reachable from this network only: a
writable guest volume, typically. It is not access control against nodes on the
network itself; anyone there can mount the volumes.

## Speed

The Mac's AppleShare client keeps one request outstanding, each answered by up to
eight 578-byte ATP packets, so a read moves at most about 4.6 KB per round trip.
Across tunnels (75-190 ms) that is 15-20 KB/s whatever the server; on one Ethernet,
much more.

## Running it

    ulat-afpd [-c /etc/ulat/afpd.conf] [-d] [-v]

EtherTalk needs CAP_NET_RAW; nothing else. `docker build --target ulat-afpd` makes an
image that holds only the static binary, run as the user appletalk (548) with
CAP_NET_RAW on the binary. Its state folder must belong to 548. A writable volume's
folder must be writable by 548 (or its group), and mounted read/write into the
container.
