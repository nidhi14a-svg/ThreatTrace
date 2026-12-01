/** @type {import('next').NextConfig} */
const nextConfig = {
  cacheComponents: true,
  partialPrefetching: true,
  async redirects() {
    return [
      {
        source: '/access',
        destination: '/scan',
        permanent: false,
      },
      {
        source: '/login',
        destination: '/scan',
        permanent: false,
      },
    ];
  },
};

export default nextConfig;
