from pathlib import Path

from docling.datamodel.accelerator_options import AcceleratorDevice, AcceleratorOptions
from docling.datamodel.base_models import InputFormat
from docling.datamodel.pipeline_options import PdfPipelineOptions, RapidOcrOptions
from docling.document_converter import DocumentConverter, ImageFormatOption

# Model weights downloaded once with:
#   uv run docling-tools models download layout tableformer rapidocr -o models
# Docling then loads them from this folder and never contacts Hugging Face.
MODELS_DIR = Path(__file__).parent / "models"

pipeline_options = PdfPipelineOptions(
    artifacts_path=MODELS_DIR,
    do_ocr=True,
    ocr_options=RapidOcrOptions(),
    accelerator_options=AcceleratorOptions(
        num_threads=4,
        device=AcceleratorDevice.CPU,
    ),
)

converter = DocumentConverter(
    format_options={
        InputFormat.IMAGE: ImageFormatOption(pipeline_options=pipeline_options)
    }
)

result = converter.convert("image_2.png")
print(result.document.export_to_markdown())
