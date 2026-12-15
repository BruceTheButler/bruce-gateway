---
name: imagegen
description: Generate and edit raster images using Bruce's image_gen tool.
---

Use image_gen for raster illustrations, photo edits, previews, and cutouts. For simple UI shapes or established icon sets, use the project's normal code or vector workflow.

- Describe subject, setting, framing, viewpoint, lighting, and style. Specify where the image will be used so its composition suits the job.
- Quote exact text and specify placement, hierarchy, and contrast. Inspect lettering before treating the asset as final.
- For edits, supply reference paths in the order mentioned in the prompt. Use up to four PNG, JPEG, or WebP files totalling at most 20 MiB. Say what each image contributes and identify what must stay fixed, including subjects, proportions, colours, and text.
- Set transparent_background for an asset that needs alpha and describe the desired edge treatment. Preserve alpha when processing the result.
- Request one image per call. For variants, keep the relevant constraints and vary only what the user wants to compare.
- The tool returns a workspace path. Inspect that file, put project assets at their intended paths, and verify the result. Preserve existing assets unless the user asks for replacement. Use authorised delivery for previews or attachments.
