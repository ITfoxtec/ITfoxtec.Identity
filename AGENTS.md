# Repository Guidelines

## Project Structure & Module Organization
Solution `ITfoxtec.Identity.sln` contains the core library in `src/ITfoxtec.Identity.csproj`, the .NET 6–11 xUnit suite in `test/ITfoxtec.Identity.UnitTest` and the .NET Standard 2.0 compatibility test in `test/ITfoxtec.Identity.NetStandardTest`. Keep NuGet package metadata in the library project file and release automation in `.github/workflows/release-nuget.yml`.

## Build, Test, and Development Commands
To run the full suite locally, use Windows with the .NET 11 SDK, the ASP.NET Core runtimes for .NET 6 through 11 and .NET Framework 4.8 or later.

- `dotnet restore ITfoxtec.Identity.sln` - restore solution dependencies.
- `dotnet build ITfoxtec.Identity.sln -c Release` - build the multi-target library and tests.
- `dotnet test ITfoxtec.Identity.sln -c Release` - run all tests. Add `--no-build` after a Release build.
- `dotnet test test/ITfoxtec.Identity.UnitTest -c Release -f net6.0-windows` - run just the .NET 6 suite. Substitute another target to test a different runtime.
- `dotnet test test/ITfoxtec.Identity.NetStandardTest -c Release` - run the .NET Framework 4.8 consumer test. It checks the loaded library targets .NET Standard 2.0 and exercises JWT signing and validation.
- `dotnet pack src/ITfoxtec.Identity.csproj -c Release` - create the NuGet package locally.

## Coding Style & Naming Conventions

- Follow the surrounding C# style. Use four spaces, braces on new lines, `PascalCase` for types and public members, and `camelCase` for parameters, locals and private fields. Use the `Async` suffix for new asynchronous methods and XML comments for public APIs. Choose language features supported by all project targets.
- Prefer constructor injection for service dependencies. Put new enums in their own files. Keep shared parameters in the same relative order across related methods. Use implementation comments to explain non-obvious protocol or compatibility constraints.
- Trace public callers before changing behaviour. Make the smallest change that meets the requirement. Preserve overloads, parameter order, exception behaviour and previously serialised data unless the fix requires a change.
- Reuse protocol models, constants and helpers when their behaviour fits. Keep browser and hosting assumptions in the consuming integration. Add a public API only for a concrete caller requirement.
- Keep validation free of side effects. Let the operation that owns a state change apply it after validation succeeds. Read older formats at the point where they enter the library.

## Test coverage

- Use the public API and inputs that match production. For a rejected operation, check whether it changed observable state. Adapt fixtures to the production contract.
- Aim for at least 75% line coverage of the `ITfoxtec.Identity` library in the .NET 11 Release build. Measure this target separately and exclude the test assembly.
- Prioritise token validation, authorisation decisions and protocol flows. Cover both expected results and rejection paths.
- Measure with `dotnet test test/ITfoxtec.Identity.UnitTest/ITfoxtec.Identity.UnitTest.csproj -c Release -f net11.0-windows --collect "Code Coverage;Format=Cobertura" --results-directory artifacts/test-coverage/net11 -- DataCollectionRunSettings.DataCollectors.DataCollector.Configuration.IncludeTestAssembly=false`.

## Release / NuGet
- Releases are published through `.github/workflows/release-nuget.yml` when a GitHub Release is published.
- Pull requests to `main` run `.github/workflows/test.yml`. The release workflow runs the same checks on the release commit before packing and publishing to NuGet.
- The GitHub release must target `main`; make sure `main` contains the release commit before publishing.
- The GitHub release tag must match `<Version>` in `src/ITfoxtec.Identity.csproj` exactly.
- `<AssemblyVersion>` and `<FileVersion>` must match `<Version>`.
- GitHub prerelease status must match the NuGet version: prereleases require a SemVer suffix such as `2.18.0-beta.1`; stable releases must not have a suffix.
- NuGet publishing uses Trusted Publishing through `NuGet/login@v1`; do not add a long-lived NuGet API key.
- The GitHub Actions secret `NUGET_USER` must contain the NuGet package owner name.
- NuGet packages cannot be overwritten. If a version has been published, bump the package version before preparing another release.
