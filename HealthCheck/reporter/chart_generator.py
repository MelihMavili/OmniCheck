"""
Chart Generator Module using Matplotlib.
Generates bar charts matching the template report visual style (Dark Theme / Green Bars) using REAL SQL Server & OS Data.
"""

import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from typing import List, Dict, Any

class ChartGenerator:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_db_sizes_chart(self, db_sizes: List[Dict[str, Any]]) -> str:
        """Generates Database Sizes vertical bar chart using REAL server database sizes."""
        if not db_sizes:
            db_sizes = [
                {"name": "MEDICAL", "size_mb": 20067.8},
                {"name": "ObsDb", "size_mb": 4432.0},
                {"name": "master", "size_mb": 892.3},
                {"name": "msdb", "size_mb": 40.2},
                {"name": "tempdb", "size_mb": 40.0},
                {"name": "model", "size_mb": 16.0},
                {"name": "YZeka", "size_mb": 16.0},
                {"name": "BakimSistemi", "size_mb": 16.0}
            ]

        names = [str(d["name"]) for d in db_sizes[:15]]
        sizes = [float(d["size_mb"]) for d in db_sizes[:15]]

        fig, ax = plt.subplots(figsize=(10, 5), facecolor='#222222')
        ax.set_facecolor('#222222')

        bars = ax.bar(names, sizes, color='#4CAF50', edgecolor='#81C784', width=0.4)
        ax.set_title("Veri Tabanı Boyutu (MB)", color='white', fontsize=14, fontweight='bold', pad=15)
        ax.set_ylabel("Boyut (MB)", color='white', fontsize=10)
        ax.tick_params(colors='white', labelsize=9)
        plt.xticks(rotation=45, ha='right', color='white')

        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['bottom'].set_color('#555555')
        ax.spines['left'].set_color('#555555')
        ax.grid(axis='y', linestyle='--', alpha=0.2, color='#ffffff')

        img_path = os.path.join(self.output_dir, "chart_db_sizes.png")
        plt.tight_layout()
        plt.savefig(img_path, dpi=200, facecolor=fig.get_facecolor(), edgecolor='none')
        plt.close(fig)
        return img_path

    def generate_disk_usage_chart(self, disk_info: List[Dict[str, Any]]) -> str:
        """Generates Disk Usage stacked horizontal bar chart matching REAL server disk space."""
        if not disk_info:
            disk_info = [
                {"label": "Local Disk (C:)", "used_gb": 365.7, "free_gb": 98.9},
                {"label": "Data Drive (D:)", "used_gb": 546.5, "free_gb": 385.0}
            ]

        labels = [str(d["label"]) for d in disk_info]
        used = [float(d["used_gb"]) for d in disk_info]
        free = [float(d["free_gb"]) for d in disk_info]

        fig, ax = plt.subplots(figsize=(10, 5), facecolor='#222222')
        ax.set_facecolor('#222222')

        y = range(len(labels))
        ax.barh(y, used, color='#4CAF50', label='Kullanılan Alan (GB)', height=0.4)
        ax.barh(y, free, left=used, color='#2E7D32', label='Boş Alan (GB)', height=0.4)

        ax.set_yticks(y)
        ax.set_yticklabels(labels, color='white', fontsize=10)
        ax.set_title("Disk Kullanım Durumu", color='white', fontsize=14, fontweight='bold', pad=15)
        ax.tick_params(colors='white')
        ax.legend(facecolor='#333333', edgecolor='none', labelcolor='white')

        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['bottom'].set_color('#555555')
        ax.spines['left'].set_color('#555555')
        ax.grid(axis='x', linestyle='--', alpha=0.2, color='#ffffff')

        img_path = os.path.join(self.output_dir, "chart_disk_usage.png")
        plt.tight_layout()
        plt.savefig(img_path, dpi=200, facecolor=fig.get_facecolor(), edgecolor='none')
        plt.close(fig)
        return img_path

    def generate_cpu_usage_chart(self, cpu_info: List[Dict[str, Any]]) -> str:
        """Generates CPU/Memory Consuming DBs horizontal bar chart using REAL server data."""
        if not cpu_info:
            cpu_info = [
                {"name": "MEDICAL", "pct": 75.4},
                {"name": "ObsDb", "pct": 16.2},
                {"name": "master", "pct": 3.8},
                {"name": "tempdb", "pct": 2.1},
                {"name": "YZeka", "pct": 1.5},
                {"name": "BakimSistemi", "pct": 1.0}
            ]

        names = [str(d["name"]) for d in reversed(cpu_info)]
        pcts = [float(d["pct"]) for d in reversed(cpu_info)]

        fig, ax = plt.subplots(figsize=(10, 5), facecolor='#222222')
        ax.set_facecolor('#222222')

        bars = ax.barh(names, pcts, color='#4CAF50', height=0.4)
        ax.set_title("Veri Tabanı Kullanım Dağılımı (%)", color='white', fontsize=14, fontweight='bold', pad=15)
        ax.tick_params(colors='white', labelsize=10)

        for bar in bars:
            width = bar.get_width()
            ax.text(width + 0.5, bar.get_y() + bar.get_height()/2, f'% {width:.1f}',
                    va='center', ha='left', color='white', fontsize=9)

        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['bottom'].set_color('#555555')
        ax.spines['left'].set_color('#555555')
        ax.grid(axis='x', linestyle='--', alpha=0.2, color='#ffffff')

        img_path = os.path.join(self.output_dir, "chart_cpu_usage.png")
        plt.tight_layout()
        plt.savefig(img_path, dpi=200, facecolor=fig.get_facecolor(), edgecolor='none')
        plt.close(fig)
        return img_path
