// The setup video's page, served by the relay Worker at https://receiptvalet.email/setup-video
// (added Dec 27, 2026). The app links to this address from its first setup step and from its
// guide, and holds nothing of the video itself: the video can be replaced without a new build of
// the app, by putting a new file in the bucket.
//
// The video is one MP4 in the R2 bucket under VIDEO_KEY, put there by the operator; captions, if
// any, are a WebVTT file under CAPTIONS_KEY. Until a video is there the page says so. Nothing
// about a visitor is stored or logged.

export const VIDEO_KEY = "public/setup-video.mp4";
export const CAPTIONS_KEY = "public/setup-video.vtt";
export const VIDEO_PATH = "/setup-video.mp4";
export const CAPTIONS_PATH = "/setup-video.vtt";

/**
 * The page as HTML.
 * @param {{ hasVideo: boolean, hasCaptions: boolean }} have what is in the bucket
 */
export function setupVideoPage({ hasVideo, hasCaptions }) {
  const captions = hasCaptions
    ? `\n  <track kind="captions" srclang="en" label="English" src="${CAPTIONS_PATH}" default>`
    : "";
  const main = hasVideo
    ? `<video controls playsinline preload="metadata" src="${VIDEO_PATH}">${captions}
  Your browser cannot play this video.
</video>
<p>The video shows the app being set up from its first screen to the first receipt. Every step is also in the user guide inside the app (the book at the top of the first screen).</p>`
    : `<p>The setup video is not available yet. Every step of setup is in the user guide inside the app (the book at the top of the first screen).</p>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Receipt Valet: setup video</title>
<style>
  body { font: 17px/1.5 -apple-system, system-ui, "Segoe UI", sans-serif; color: #1c1c1e; background: #fff; max-width: 42rem; margin: 0 auto; padding: 1.5rem 1.25rem 3rem; }
  h1 { font-size: 1.7rem; color: #4B2C9B; }
  video { display: block; width: 100%; max-height: 80vh; background: #000; border-radius: 12px; }
  a { color: #4B2C9B; }
  @media (prefers-color-scheme: dark) { body { color: #f2f2f7; background: #1c1c1e; } h1, a { color: #BBA8F5; } }
</style>
</head>
<body>
<h1>Receipt Valet: setup video</h1>
${main}
<p><a href="/privacy">Privacy</a></p>
</body>
</html>
`;
}
