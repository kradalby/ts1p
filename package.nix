# callPackage-style, so `.override { buildGoModule = …; }` swaps the Go.
{ lib, buildGoModule }:
buildGoModule {
  pname = "ts1p";
  version = "0-unstable-2026-12-01";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.fileFilter (f: f.hasExt "go" || f.name == "go.mod" || f.name == "go.sum") ./.;
  };
  # `go run ./cmd/vendorhash update` keeps it in sync with go.mod.
  vendorHash = (lib.importJSON ./flakehashes.json).vendorHash;
  subPackages = [ "cmd/ts1p" ];
  meta.mainProgram = "ts1p";
}
