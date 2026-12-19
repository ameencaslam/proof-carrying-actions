#!/usr/bin/env node
"use strict";

const { main } = require("../src/cli");

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    process.stderr.write(JSON.stringify({ schema: "pca.error.v1", error: String(error) }) + "\n");
    process.exitCode = 2;
  });
