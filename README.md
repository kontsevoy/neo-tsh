# Neo TSH

This experiment of generating client binaries for Teleport using 100% AI.
The initial prompt is saved in AGENTS.md

The code was generated from `client-spec` which is a language-agnostic
abstraction describing the API offered by the `teleport` daemon.

Theoretically, it allows to generate clients using any programming language.

## Building

> make

This produces `./neo-tsh` executable, tested on MacOS and Linux. 

* It is much faster than stock `tsh` and its only 9MB
* It passes all tests against a live cluster
* It is fully `tsh` compatible. Same flags. Same treatment of `~/.tsh`

## New features

It offers nicer CLI user experience: better messages/language, coloring,
and formatting.

## Limitations

The feature set, the spec and tests were generated against the OSS repo.
Enterprise features are not implemented.
