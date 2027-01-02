/**
 * osImage — what this browser can say about an update image before it sends a byte (the device's own check is otaimg.rs `check`,
 * and it runs only when the whole file has arrived). An update is `heqk8.img`: 2 MiB with the boot loader, then the header of
 * the signed system. The device keeps its boot loader: an image with another one is refused, and comes in only over USB.
 * No imports, so that the unit tests can read it.
 */
export const LOADER_BYTES = 0x200000; // boot-abi HBOOT_PAYLOAD_OFFSET
const MAGIC = [0x48, 0x51, 0x4b, 0x50, 0x4c, 0x44, 0x33, 0x00]; // boot-abi PAYLOAD_MAGIC, as it lies in the file: "HQKPLD3"

/** Why the device would refuse this file, or null when nothing speaks against it. `installed`: `boot_loader` of GET /api/system;
 *  without it (an older image, or no factory layout) only the device can compare. */
export async function imageProblem(file: Uint8Array, installed: string | null | undefined, sha256: (b: Uint8Array) => Promise<string>): Promise<string | null> {
  if (!MAGIC.every((b, i) => file[LOADER_BYTES + i] === b)) return 'This is not an update. An update is the file heqk8.img, not the large image for the storage. Nothing was sent.';
  if (installed && (await sha256(file.subarray(0, LOADER_BYTES))) !== installed.toLowerCase())
    return 'This update has a different boot loader, so the device would refuse it. Nothing was sent. Write the large image of this version to the device over USB instead. That erases the device, with its rules and settings.';
  return null;
}
