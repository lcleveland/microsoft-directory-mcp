# Static Go binary. Refresh vendorHash whenever go.mod/go.sum change:
#   nix build .#microsoft-directory-mcp 2>&1 | grep 'got:'
{
  lib,
  buildGoModule,
  poppler-utils,
  versionCheckHook,
}:

buildGoModule (finalAttrs: {
  pname = "microsoft-directory-mcp";
  version = "0.1.0";

  # Only the Go tree, so editing docs or Nix does not rebuild the binary.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../internal
    ];
  };

  vendorHash = "sha256-CXYBWezYREH0KgKzxEdLeDpDgsh9BCF2s/5A8E9CXTE=";

  subPackages = [ "cmd/microsoft-directory-mcp" ];
  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
    "-X"
    "github.com/lcleveland/microsoft-directory-mcp/internal/version.Version=${finalAttrs.version}"
    "-X"
    "github.com/lcleveland/microsoft-directory-mcp/internal/tools.pdftotext=${lib.getExe' poppler-utils "pdftotext"}"
  ];

  # subPackages also narrows what checkPhase tests; unset it so the whole
  # ./internal suite runs (all hermetic, httptest on loopback).
  nativeCheckInputs = [ poppler-utils ];

  preCheck = ''
    unset subPackages
  '';

  nativeInstallCheckInputs = [ versionCheckHook ];
  versionCheckProgramArg = "--version";
  doInstallCheck = true;

  meta = {
    description = "MCP server for Active Directory and Entra ID";
    homepage = "https://github.com/lcleveland/microsoft-directory-mcp";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "microsoft-directory-mcp";
  };
})
