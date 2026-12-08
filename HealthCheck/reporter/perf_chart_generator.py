import os
import glob
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional

class PerfChartGenerator:
    def __init__(self, logs_dir: str, days: int = 10):
        self.logs_dir = logs_dir
        self.days = days
        self.df = None
        self._load_data()

    def _load_data(self):
        if not self.logs_dir or not os.path.exists(self.logs_dir):
            return
            
        import subprocess
        
        # Temp folder for CSV conversion
        temp_csv_dir = os.path.join(os.getcwd(), "output", "perfmon_csv")
        os.makedirs(temp_csv_dir, exist_ok=True)
        
        blg_files = glob.glob(os.path.join(self.logs_dir, "**", "*.blg"), recursive=True)
        for blg in blg_files:
            blg_basename = os.path.basename(blg)
            csv_path = os.path.join(temp_csv_dir, blg_basename.rsplit('.', 1)[0] + '.csv')
            if not os.path.exists(csv_path):
                try:
                    subprocess.run(["relog", blg, "-f", "csv", "-o", csv_path], capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
                except Exception:
                    pass
            
        # Search for CSVs both in the original dir and in the temp dir
        csv_files = glob.glob(os.path.join(self.logs_dir, "**", "*.csv"), recursive=True)
        csv_files.extend(glob.glob(os.path.join(temp_csv_dir, "*.csv")))
        
        if not csv_files:
            return
            
        dfs = []
        for file in csv_files:
            try:
                # Perfmon CSVs usually have a weird format, first row is headers
                df_temp = pd.read_csv(file, encoding='latin1', parse_dates=[0], infer_datetime_format=True)
                df_temp.rename(columns={df_temp.columns[0]: 'Timestamp'}, inplace=True)
                df_temp['Timestamp'] = pd.to_datetime(df_temp['Timestamp'], errors='coerce')
                dfs.append(df_temp)
            except Exception as e:
                try:
                    # Fallback for generic datetime parsing
                    df_temp = pd.read_csv(file, encoding='latin1')
                    df_temp.rename(columns={df_temp.columns[0]: 'Timestamp'}, inplace=True)
                    df_temp['Timestamp'] = pd.to_datetime(df_temp['Timestamp'], errors='coerce')
                    dfs.append(df_temp)
                except:
                    pass

        if dfs:
            self.df = pd.concat(dfs, ignore_index=True)
            self.df.dropna(subset=['Timestamp'], inplace=True)
            self.df.sort_values(by='Timestamp', inplace=True)
            self.df.set_index('Timestamp', inplace=True)
            self.df = self.df[~self.df.index.duplicated(keep='last')]
            
            # Filter last N days
            cutoff_date = datetime.now() - timedelta(days=self.days)
            self.df = self.df[self.df.index >= cutoff_date]
            
            # Clean column names
            self.df.columns = [col.strip().strip('"').strip("'") for col in self.df.columns]

    def _get_columns_by_keyword(self, keywords: List[str]) -> List[str]:
        if self.df is None:
            return []
        matched = []
        for col in self.df.columns:
            col_lower = col.lower()
            if all(k.lower() in col_lower for k in keywords):
                matched.append(col)
                
        mssql_matched = [c for c in matched if 'mssql$' in c.lower()]
        if mssql_matched:
            return mssql_matched
            
        sqlserver_matched = [c for c in matched if 'sqlserver:' in c.lower()]
        if sqlserver_matched:
            return sqlserver_matched
            
        return matched

    def _plot_chart(self, title: str, col_groups: List[Dict[str, Any]], output_path: str):
        if self.df is None or self.df.empty:
            return None

        plt.style.use('default')
        fig, ax = plt.subplots(figsize=(10, 4))
        fig.patch.set_facecolor('white')
        ax.set_facecolor('white')

        ax.set_title(title, color='black', pad=15)
        
        # Add light gray grid like Perfmon
        ax.grid(color='#E0E0E0', linestyle='-', linewidth=0.5, axis='both')

        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['left'].set_color('#888888')
        ax.spines['bottom'].set_color('#888888')
        
        ax.tick_params(axis='x', colors='black')
        ax.tick_params(axis='y', colors='black')
        
        # Format X axis
        ax.xaxis.set_major_formatter(mdates.DateFormatter('%d.%m %H:%M'))
        plt.xticks(rotation=45)

        has_data = False
        for group in col_groups:
            keywords = group.get('keywords', [])
            color = group.get('color', 'green')
            label = group.get('label', '')
            is_secondary = False
            scale = group.get('scale', 1.0)
            
            cols = self._get_columns_by_keyword(keywords)
            if cols:
                # Average multiple columns if matched
                df_numeric = self.df[cols].apply(pd.to_numeric, errors='coerce')
                series_mean = df_numeric.mean(axis=1)
                
                # Smooth the data to mimic Perfmon's visual downsampling and avoid solid blocks of color
                window_size = max(1, len(series_mean) // 500)
                if window_size > 1:
                    series_mean = series_mean.rolling(window=window_size, min_periods=1).mean()
                
                scale = group.get('scale', 'auto')
                if scale == 'auto':
                    import math
                    max_val = series_mean.max()
                    if pd.isna(max_val) or max_val == 0:
                        scale = 1.0
                    else:
                        power = math.floor(2 - math.log10(abs(max_val)))
                        scale = 10 ** power
                        
                series = series_mean * scale
                formatted_label = f"{label} (x{scale:g})" if scale != 1.0 else label
                
                target_ax = ax.twinx() if is_secondary else ax
                if is_secondary:
                    target_ax.spines['top'].set_visible(False)
                    target_ax.spines['left'].set_visible(False)
                    target_ax.spines['right'].set_color('#888888')
                    target_ax.tick_params(axis='y', colors='black')
                
                target_ax.plot(self.df.index, series, color=color, linewidth=0.5, label=formatted_label)
                has_data = True
                
        if not has_data:
            plt.close(fig)
            return None

        # Force y-axis to -1 to 100 like Perfmon
        ax.set_ylim(-1, 100)

        # Add legend
        lines_1, labels_1 = ax.get_legend_handles_labels()
        lines_2, labels_2 = [], []
        if len(fig.axes) > 1:
            lines_2, labels_2 = fig.axes[1].get_legend_handles_labels()
            
        ax.legend(lines_1 + lines_2, labels_1 + labels_2, loc='upper center', bbox_to_anchor=(0.5, -0.6), ncol=3, frameon=False, labelcolor='black', fontsize=9)

        plt.subplots_adjust(bottom=0.35)
        plt.savefig(output_path, dpi=120, facecolor=fig.get_facecolor(), bbox_inches='tight')
        plt.close(fig)
        return output_path

    def generate_all_charts(self, output_dir: str) -> tuple[Dict[str, str], Dict[str, float]]:
        os.makedirs(output_dir, exist_ok=True)
        charts = {}
        stats = {}
        
        if self.df is None or self.df.empty:
            return charts, stats

        def get_stat_avg(keywords):
            cols = self._get_columns_by_keyword(keywords)
            if cols:
                df_num = self.df[cols].apply(pd.to_numeric, errors='coerce')
                val = df_num.mean(axis=1).mean()
                return float(val) if not pd.isna(val) else 0.0
            return 0.0

        def get_stat_max(keywords):
            cols = self._get_columns_by_keyword(keywords)
            if cols:
                df_num = self.df[cols].apply(pd.to_numeric, errors='coerce')
                val = df_num.max(axis=1).max()
                return float(val) if not pd.isna(val) else 0.0
            return 0.0

        stats['cpu_process'] = get_stat_avg(["processor time", "_total"])
        stats['cpu_queue'] = get_stat_avg(["processor queue length"])
        stats['active_tran_avg'] = get_stat_avg(["active transactions", "databases", "_total"])
        stats['active_tran_max'] = get_stat_max(["active transactions", "databases", "_total"])
        stats['batch_req'] = get_stat_avg(["batch requests/sec"])
        stats['grants'] = get_stat_avg(["memory grants outstanding"])
        stats['lock_wait'] = get_stat_avg(["lock wait time", "_total"])
        stats['latch_wait'] = get_stat_avg(["total latch wait time"])
        stats['attention'] = get_stat_avg(["sql attention rate"])
        stats['errors'] = get_stat_avg(["errors/sec", "user errors"])
        stats['compiles'] = get_stat_avg(["sql compilations/sec"])

        # 1
        p = self._plot_chart("CPU % Processor Time vs Processor Queue Length", [
            {"keywords": ["processor time", "_total"], "color": "red", "label": "% Processor Time"},
            {"keywords": ["processor queue length"], "color": "blue", "label": "Processor Queue Length"}
        ], os.path.join(output_dir, "perf_cpu.png"))
        if p: charts["cpu"] = p

        # 2
        p = self._plot_chart("Active Transactions vs Batch Requests/sec", [
            {"keywords": ["active transactions", "databases", "_total"], "color": "red", "label": "Active Transactions"},
            {"keywords": ["batch requests/sec"], "color": "blue", "label": "Batch Requests/sec"}
        ], os.path.join(output_dir, "perf_tran_batch.png"))
        if p: charts["tran_batch"] = p

        # 3
        p = self._plot_chart("Active Transactions vs User Connections", [
            {"keywords": ["active transactions", "databases", "_total"], "color": "red", "label": "Active Transactions"},
            {"keywords": ["user connections", "general statistics"], "color": "blue", "label": "User Connections"}
        ], os.path.join(output_dir, "perf_conn.png"))
        if p: charts["conn"] = p

        # 4a
        p = self._plot_chart("Cache Object Counts", [
            {"keywords": ["cache object counts", "_total"], "color": "blue", "label": "Cache Object Counts"}
        ], os.path.join(output_dir, "perf_cache.png"))
        if p: charts["cache"] = p

        # 4b
        p = self._plot_chart("Batch Requests/sec vs Compilations vs Re-Compilations", [
            {"keywords": ["batch requests/sec"], "color": "blue", "label": "Batch Requests/sec"},
            {"keywords": ["sql compilations/sec"], "color": "lime", "label": "SQL Compilations/sec"},
            {"keywords": ["sql re-compilations/sec"], "color": "red", "label": "SQL Re-Compilations/sec"}
        ], os.path.join(output_dir, "perf_compiles.png"))
        if p: charts["compiles"] = p

        # 5a
        p = self._plot_chart("Memory Pages & Free Bytes", [
            {"keywords": ["free & zero page list bytes"], "color": "red", "label": "Free & Zero Page List Bytes"},
            {"keywords": ["pages input/sec"], "color": "lime", "label": "Pages Input/sec"},
            {"keywords": ["pages output/sec"], "color": "blue", "label": "Pages Output/sec"}
        ], os.path.join(output_dir, "perf_ram.png"))
        if p: charts["ram"] = p

        # 5b
        p = self._plot_chart("Target Server Memory vs Total Server Memory", [
            {"keywords": ["target server memory"], "color": "blue", "label": "Target Server Memory"},
            {"keywords": ["total server memory"], "color": "lime", "label": "Total Server Memory"}
        ], os.path.join(output_dir, "perf_memory.png"))
        if p: charts["memory"] = p

        # 5c
        p = self._plot_chart("Memory Grants Outstanding", [
            {"keywords": ["memory grants outstanding"], "color": "blue", "label": "Memory Grants Outstanding"}
        ], os.path.join(output_dir, "perf_grants.png"))
        if p: charts["grants"] = p

        # 6
        p = self._plot_chart("Page Lookups vs Reads vs Writes", [
            {"keywords": ["page lookups/sec"], "color": "blue", "label": "Page Lookups/sec"},
            {"keywords": ["page reads/sec"], "color": "lime", "label": "Page Reads/sec"},
            {"keywords": ["page writes/sec"], "color": "red", "label": "Page Writes/sec"}
        ], os.path.join(output_dir, "perf_io.png"))
        if p: charts["io"] = p

        # 7
        p = self._plot_chart("Total Latch Wait Time vs Lock Wait Time", [
            {"keywords": ["total latch wait time"], "color": "blue", "label": "Total Latch Wait Time (ms)"},
            {"keywords": ["lock wait time", "_total"], "color": "red", "label": "Lock Wait Time (ms)"}
        ], os.path.join(output_dir, "perf_locks.png"))
        if p: charts["locks"] = p

        # 8
        p = self._plot_chart("Disk Bytes/sec vs Disk Transfers/sec", [
            {"keywords": ["disk bytes/sec", "_total"], "color": "red", "label": "Disk Bytes/sec"},
            {"keywords": ["disk transfers/sec", "_total"], "color": "blue", "label": "Disk Transfers/sec"}
        ], os.path.join(output_dir, "perf_disk.png"))
        if p: charts["disk"] = p

        # 9
        p = self._plot_chart("Errors/sec vs SQL Attention rate", [
            {"keywords": ["errors/sec", "user errors"], "color": "red", "label": "Errors/sec"},
            {"keywords": ["sql attention rate"], "color": "blue", "label": "SQL Attention rate"}
        ], os.path.join(output_dir, "perf_errors.png"))
        if p: charts["errors"] = p

        return charts, stats
