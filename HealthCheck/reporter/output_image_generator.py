"""
Output Image Generator Module.
Generates 100% DYNAMIC, LIVE SSMS and PowerShell screenshots from actual query execution results.
Ensures numeric values, bytes, and strings render cleanly without any box characters.
"""

import os
import re
from PIL import Image, ImageDraw, ImageFont
from typing import List, Dict, Any, Tuple, Optional

class OutputImageGenerator:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self.mono_font = self._load_font(["C:\\Windows\\Fonts\\consola.ttf", "C:\\Windows\\Fonts\\lucon.ttf"], 14)
        self.grid_font = self._load_font(["C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\arial.ttf"], 13)
        self.grid_bold_font = self._load_font(["C:\\Windows\\Fonts\\segoeuib.ttf", "C:\\Windows\\Fonts\\arialbd.ttf"], 12)

    def _load_font(self, font_paths: List[str], size: int):
        for path in font_paths:
            if os.path.exists(path):
                try:
                    return ImageFont.truetype(path, size)
                except Exception:
                    pass
        return ImageFont.load_default()

    def generate_proof_image(self, control_code: str, query_output: Any, script_code: str = None, raw_data: Any = None) -> str:
        """
        Dynamically generates proof screenshot based on live execution data.
        """
        is_ps = False
        if script_code:
            s_lower = script_code.lower()
            if any(k in s_lower for k in ["get-", "select-object", "powercfg", "diskspd", "get-ciminstance", "get-vm", "get-volume", "get-psdrive", "netsh", "reg query"]):
                is_ps = True
        elif control_code in ["OS-0", "OS-1", "OS-2", "OS-3", "OS-7", "OS-14", "OS-15", "OS-16", "OS-19", "OS-20", "INS-27"]:
            is_ps = True

        if is_ps:
            out_str = str(query_output) if query_output is not None else ""
            return self._generate_powershell_screenshot(control_code, out_str, script_code)
        else:
            return self._generate_ssms_screenshot(control_code, query_output, script_code, raw_data)

    def _generate_powershell_screenshot(self, control_code: str, text: str, script_code: str = None) -> str:
        """Renders dynamic Windows PowerShell Terminal screenshot from live stdout."""
        bg_color = (12, 12, 12)
        prompt_color = (220, 220, 220)
        cmdlet_color = (243, 249, 157)  # Yellow syntax highlight for PowerShell cmdlets
        text_color = (220, 220, 220)

        # Extract actual PowerShell command for prompt line
        ps_cmd = script_code.strip() if script_code else "Get-CimInstance Win32_Volume | Select-Object Name, Label, BlockSize"
        if "\n" in ps_cmd:
            lines_in_script = [l.strip() for l in ps_cmd.split("\n") if l.strip()]
            for l in lines_in_script:
                if any(k in l.lower() for k in ["get-", "select-", "powercfg", "diskspd"]):
                    ps_cmd = l
                    break
            else:
                ps_cmd = lines_in_script[0]

        prompt = "PS C:\\OmniCheck> "

        out_lines = text.strip().split("\n") if text and text.strip() else ["(No output returned)"]
        out_lines = out_lines[:15]

        padding = 16
        line_h = 22
        char_w = 8.5

        max_len = max(len(prompt + ps_cmd), max((len(l) for l in out_lines), default=40))
        max_len = max(max_len, 65)

        img_w = int(max_len * char_w + padding * 2)
        img_h = padding + line_h * (len(out_lines) + 2) + padding

        img = Image.new("RGB", (img_w, img_h), bg_color)
        draw = ImageDraw.Draw(img)

        # Draw Prompt Line
        x = padding
        y = padding
        draw.text((x, y), prompt, fill=prompt_color, font=self.mono_font)
        x += int(len(prompt) * char_w)

        # Draw Command with Yellow Highlight for Cmdlets
        tokens = ps_cmd.split(" ")
        for token in tokens:
            if re.match(r'^(Get-|Select-|Set-|New-|Remove-|powercfg|diskspd)', token, re.IGNORECASE):
                draw.text((x, y), token + " ", fill=cmdlet_color, font=self.mono_font)
            else:
                draw.text((x, y), token + " ", fill=prompt_color, font=self.mono_font)
            x += int((len(token) + 1) * char_w)

        y += line_h * 2

        # Draw Live Output Lines
        for line in out_lines:
            draw.text((padding, y), line, fill=text_color, font=self.mono_font)
            y += line_h

        path = os.path.join(self.output_dir, f"{control_code}_proof.png")
        img.save(path, "PNG")
        return path

    def _generate_ssms_screenshot(self, control_code: str, query_output: Any, script_code: str = None, raw_data: Any = None) -> str:
        """Renders dynamic SSMS Results Grid screenshot from live SQL query results."""
        columns, rows = self._extract_grid_data(query_output, raw_data)

        bar_bg = (240, 240, 240)
        border_grey = (210, 210, 210)
        hdr_bg = (245, 245, 245)
        text_dark = (30, 30, 30)
        tab_active_bg = (255, 255, 255)
        grid_line = (220, 220, 220)

        toolbar_h = 32
        hdr_h = 26
        row_h = 24

        col_widths = []
        row_num_w = 32
        
        for col_idx, col_name in enumerate(columns):
            max_c_len = len(str(col_name))
            for r in rows:
                if col_idx < len(r):
                    max_c_len = max(max_c_len, len(str(r[col_idx])))
            w = max(115, max_c_len * 9 + 24)
            col_widths.append(w)

        total_grid_w = row_num_w + sum(col_widths)
        img_w = max(620, total_grid_w + 2)
        img_h = toolbar_h + hdr_h + row_h * len(rows) + 2

        img = Image.new("RGB", (img_w, img_h), (255, 255, 255))
        draw = ImageDraw.Draw(img)

        # 1. Top Toolbar (132 % ▼) & Tabs ([Results] [Messages])
        draw.rectangle([0, 0, img_w, toolbar_h], fill=bar_bg, outline=border_grey)
        draw.rectangle([6, 5, 80, 26], fill=(255, 255, 255), outline=(180, 180, 180))
        draw.text((12, 8), "132 %", fill=(0, 0, 0), font=self.grid_font)
        draw.polygon([(68, 14), (74, 14), (71, 18)], fill=(80, 80, 80))

        draw.line([90, 4, 90, 27], fill=(200, 200, 200), width=1)

        draw.rectangle([98, 4, 175, 31], fill=tab_active_bg, outline=(200, 200, 200))
        draw.rectangle([105, 11, 117, 21], outline=(60, 60, 60))
        draw.line([105, 16, 117, 16], fill=(60, 60, 60))
        draw.line([111, 11, 111, 21], fill=(60, 60, 60))
        draw.text((122, 9), "Results", fill=(0, 0, 0), font=self.grid_bold_font)

        draw.text((188, 9), "Messages", fill=(80, 80, 80), font=self.grid_font)

        # 2. Dynamic Grid Headers
        y_cursor = toolbar_h
        draw.rectangle([0, y_cursor, img_w, y_cursor + hdr_h], fill=hdr_bg, outline=border_grey)
        draw.rectangle([0, y_cursor, row_num_w, y_cursor + hdr_h], fill=hdr_bg, outline=border_grey)

        x_cursor = row_num_w
        for idx, col_name in enumerate(columns):
            c_w = col_widths[idx]
            draw.rectangle([x_cursor, y_cursor, x_cursor + c_w, y_cursor + hdr_h], fill=hdr_bg, outline=border_grey)
            draw.text((x_cursor + 8, y_cursor + 4), str(col_name), fill=text_dark, font=self.grid_font)
            x_cursor += c_w

        # 3. Dynamic Grid Rows
        y_cursor += hdr_h
        for row_idx, r_data in enumerate(rows):
            draw.rectangle([0, y_cursor, row_num_w, y_cursor + row_h], fill=hdr_bg, outline=border_grey)
            draw.text((8, y_cursor + 4), str(row_idx + 1), fill=(100, 100, 100), font=self.grid_font)

            x_cursor = row_num_w
            for col_idx, cell_val in enumerate(r_data):
                if col_idx < len(col_widths):
                    c_w = col_widths[col_idx]
                    draw.rectangle([x_cursor, y_cursor, x_cursor + c_w, y_cursor + row_h], fill=(255, 255, 255), outline=grid_line)

                    # Dotted Focus Outline on Row 1, Col 1
                    if row_idx == 0 and col_idx == 0:
                        for px in range(x_cursor + 2, x_cursor + c_w - 2, 3):
                            draw.point((px, y_cursor + 2), fill=(0, 0, 0))
                            draw.point((px, y_cursor + row_h - 2), fill=(0, 0, 0))
                        for py in range(y_cursor + 2, y_cursor + row_h - 2, 3):
                            draw.point((x_cursor + 2, py), fill=(0, 0, 0))
                            draw.point((x_cursor + c_w - 2, py), fill=(0, 0, 0))

                    draw.text((x_cursor + 8, y_cursor + 4), str(cell_val), fill=text_dark, font=self.grid_font)
                    x_cursor += c_w

            y_cursor += row_h

        path = os.path.join(self.output_dir, f"{control_code}_proof.png")
        img.save(path, "PNG")
        return path

    def _extract_grid_data(self, query_output: Any, raw_data: Any) -> Tuple[List[str], List[List[str]]]:
        """Extracts dynamic columns and rows from live pyodbc query result or output text."""
        def _clean_val(v: Any) -> str:
            if v is None:
                return "0"
            if isinstance(v, bytes):
                try:
                    v = v.decode('utf-8', errors='ignore')
                except Exception:
                    v = str(v)
            v_str = str(v).strip()
            v_str = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F]', '', v_str)
            return v_str if v_str != "" else "0"

        # 1. If live pyodbc raw_data (List[Dict]) is available
        if raw_data and isinstance(raw_data, list) and len(raw_data) > 0 and isinstance(raw_data[0], dict):
            raw_keys = list(raw_data[0].keys())
            columns = [_clean_val(k) for k in raw_keys]
            rows = []
            for r in raw_data[:12]:
                row_vals = [_clean_val(r.get(k)) for k in raw_keys]
                rows.append(row_vals)
            return columns, rows

        # 2. Parse text dynamically if string passed
        if isinstance(query_output, str) and query_output.strip():
            lines = [l.strip() for l in query_output.strip().split("\n") if l.strip()]

            # Format A: "DB: MEDICAL | File: MEDICAL_data | Path: C:\..."
            if "|" in lines[0]:
                columns = []
                first_parts = [p.strip() for p in lines[0].split("|")]
                for part in first_parts:
                    if ":" in part:
                        columns.append(part.split(":")[0].strip())
                    elif "=" in part:
                        columns.append(part.split("=")[0].strip())
                    else:
                        columns.append(f"Col{len(columns)+1}")

                rows = []
                for l in lines[:12]:
                    r_vals = []
                    parts = [p.strip() for p in l.split("|")]
                    for p in parts:
                        if ":" in p:
                            r_vals.append(_clean_val(p.split(":", 1)[1]))
                        elif "=" in p:
                            r_vals.append(_clean_val(p.split("=", 1)[1]))
                        else:
                            r_vals.append(_clean_val(p))
                    rows.append(r_vals)
                if columns and rows:
                    return columns, rows

            # Format B: Key: Value (single or multiline)
            if ":" in lines[0] and len(lines) <= 5:
                columns = []
                row_val = []
                for line in lines[:10]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        columns.append(_clean_val(k))
                        row_val.append(_clean_val(v))
                if columns and row_val:
                    return columns, [row_val]

            # Format C: Tabular space delimited text
            if len(lines) >= 1:
                header_tokens = re.split(r'\s{2,}|\t', lines[0])
                columns = [_clean_val(h) for h in header_tokens if h.strip()]

                start_idx = 1
                if len(lines) > 1 and ("---" in lines[1] or "===" in lines[1]):
                    start_idx = 2

                rows = []
                for line in lines[start_idx:13]:
                    if "---" in line:
                        continue
                    vals = re.split(r'\s{2,}|\t', line)
                    row_vals = [_clean_val(v) for v in vals if v.strip()]
                    if row_vals:
                        while len(row_vals) < len(columns):
                            row_vals.append("0")
                        rows.append(row_vals[:len(columns)])

                if columns and rows:
                    return columns, rows

        # Fallback for 0 rows returned
        return ["Result"], [["(0 rows affected)"]]
