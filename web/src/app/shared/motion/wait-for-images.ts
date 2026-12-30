export async function waitForImages(
  element: HTMLElement,
  limitMilliseconds: number,
): Promise<void> {
  const images = [...element.querySelectorAll('img')].filter((image) => 'decode' in image);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, limitMilliseconds);
  });
  await Promise.race([
    Promise.all(images.map((image) => image.decode().catch(() => undefined))),
    limit,
  ]);
  clearTimeout(timer);
}
