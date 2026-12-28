import { defineConfig } from "vite";
import pyodideAssets from "crypto-lab-hidden-bit/vite-pyodide";
import pythonKit from "crypto-lab-hidden-bit/vite-python-kit";

export default defineConfig({
  base: "/crypto-lab-distance-bounding/",
  worker: { format: "es" as const },
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: "python",
      fileName: "distance-bounding-python-kit.zip",
      prefix: "distance-bounding-python-kit",
    }),
  ],
});
