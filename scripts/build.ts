const minify = Bun.argv.includes("--minify");
const projectRoot = new URL("..", import.meta.url);
const entryFile = Bun.fileURLToPath(new URL("src/index.ts", projectRoot));
const outDir = Bun.fileURLToPath(new URL("dist", projectRoot));
const outFile = Bun.fileURLToPath(new URL("dist/_worker.js", projectRoot));

const existingOut = Bun.file(outFile);
if (await existingOut.exists()) {
  await existingOut.delete();
}

const result = await Bun.build({
  entrypoints: [entryFile],
  outdir: outDir,
  naming: "_worker.js",
  target: "browser",
  format: "esm",
  minify,
  sourcemap: "none",
});

if (!result.success) {
  console.error("Build failed:");
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

const sizeKB = (Bun.file(outFile).size / 1024).toFixed(1);
console.log(`Built ${outFile} (${sizeKB} KB, minify=${minify})`);
