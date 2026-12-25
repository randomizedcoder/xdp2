# proto-audit-tshark-master — tshark built from Wireshark master.
#
# The proto-audit verification discipline uses the released wireshark-cli
# (4.6.x) as the empirical oracle, but a few curated protocols have
# dissectors that only exist on Wireshark master (the GUE dissector,
# epan/dissectors/packet-gue.c, landed 2026-08 with the Linux private
# flags/REMCSUM decode following 2026-11 — after 4.6 branched). For
# those families this package is the oracle: same nixpkgs wireshark-cli
# derivation, source pinned to a Wireshark master commit.
#
# The only nixpkgs patch (lookup-dumpcap-in-path.patch, aimed at live
# capture) is dropped; file dissection with `tshark -r` does not use
# dumpcap. Bump rev/hash together when a newer master dissectors are
# needed.

{ pkgs }:

pkgs.wireshark-cli.overrideAttrs (old: rec {
  pname = "tshark-master";
  # Wireshark master (5.1.0-dev), 2026-11-08: includes the GUE
  # dissector with the private flags/REMCSUM and ExID decoding.
  version = "5.1.0-master";
  src = pkgs.fetchFromGitHub {
    owner = "wireshark";
    repo = "wireshark";
    rev = "6aae7897f1983c00210193f3f863b719f05638d8";
    hash = "sha256-HTlznMd0+Q3X2oMqFBvy0YLvX1bbo28gQFjIxaNY8FM=";
  };
  patches = [ ];
})
