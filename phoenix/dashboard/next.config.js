/** @type {import("next").NextConfig} */
const nextConfig = {
  distDir: process.env.PHOENIX_SECOND_INSTANCE
    ? '.phoenix-build-3002'
    : '.phoenix-build',
};

module.exports = nextConfig;
