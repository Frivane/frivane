"""Turn the NASA deep star map (OpenEXR, linear light) into an 8-bit PNG.

Run by scene-images.sh inside Blender in background mode:
    Blender --background --factory-startup --python stars_png.py -- IN.exr OUT.png
Each channel gets a soft shoulder v / (1 + v) after a +1 stop exposure, so
bright stars keep their color instead of clipping. Developer tool; ships nothing.
"""
import sys

import bpy

EXPOSURE_STOPS = 1.0


def main():
    source, target = sys.argv[sys.argv.index("--") + 1:][:2]
    image = bpy.data.images.load(source)
    pixels = list(image.pixels)
    gain = 2.0 ** EXPOSURE_STOPS
    for i in range(0, len(pixels), 4):
        for c in range(3):
            v = pixels[i + c] * gain
            pixels[i + c] = v / (1.0 + v)
    image.pixels = pixels
    image.colorspace_settings.name = "Linear Rec.709"
    scene = bpy.context.scene
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_depth = "8"
    scene.view_settings.view_transform = "Standard"
    image.save_render(target, scene=scene)
    print(f"[landing-3d] wrote {target}")


main()
