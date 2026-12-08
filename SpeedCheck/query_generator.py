import random

class DynamicQueryGenerator:
    def __init__(self, schema_data):
        self.schema = schema_data
        self.tables = list(schema_data.keys())
        self.parameter_sniffing_enabled = False 

    def set_parameter_sniffing(self, enabled: bool):
        """Arayüzden gelen Checkbox durumuna göre Parameter Sniffing modunu açar/kapatır."""
        self.parameter_sniffing_enabled = enabled

    def _get_random_column(self, table_name, data_type_filter=None):
        columns = self.schema[table_name]
        if data_type_filter:
            filtered = [c for c in columns if data_type_filter in c['type'].lower()]
            if filtered:
                return random.choice(filtered)['name']
        return random.choice(columns)['name']

    def generate_heavy_select(self):
        table_name = random.choice(self.tables)
        
        if self.parameter_sniffing_enabled and random.random() < 0.30:
            int_col = self._get_random_column(table_name, "int")
            if int_col:
                poison_val = random.choice([999999, -1, 0, 55555])
                return f"SELECT TOP 5000 * FROM {table_name} WHERE {int_col} = {poison_val} -- [POISONED PLAN CACHE]"

        limit = random.choice([50, 100, 500, 2000, 5000])
        complexity = random.choice(["simple", "order_by", "where_like", "where_numeric"])
        
        if complexity == "simple":
            return f"SELECT TOP {limit} * FROM {table_name}"
            
        elif complexity == "order_by":
            sort_col = self._get_random_column(table_name)
            return f"SELECT TOP {limit} * FROM {table_name} ORDER BY {sort_col} DESC"
            
        elif complexity == "where_like":
            varchar_col = self._get_random_column(table_name, "varchar")
            if varchar_col:
                search_term = random.choice(["%A%", "%Test%", "%1%", "X%", "%Yilmaz%"])
                return f"SELECT TOP {limit} * FROM {table_name} WHERE {varchar_col} LIKE '{search_term}'"
            else:
                return f"SELECT TOP {limit} * FROM {table_name}"
                
        elif complexity == "where_numeric":
            int_col = self._get_random_column(table_name, "int")
            if int_col:
                val = random.randint(1, 100)
                op = random.choice(["=", ">", "<", ">="])
                return f"SELECT TOP {limit} * FROM {table_name} WHERE {int_col} {op} {val}"
            else:
                return f"SELECT TOP {limit} * FROM {table_name}"

    def generate_join_query(self):
        if len(self.tables) < 2:
            return self.generate_heavy_select()

        table1, table2 = random.sample(self.tables, 2)
        limit = random.choice([100, 500, 1000])

        cols1 = {c['name'] for c in self.schema[table1]}
        cols2 = {c['name'] for c in self.schema[table2]}
        common_cols = list(cols1.intersection(cols2))

        if common_cols:
            join_col = random.choice(common_cols)
            return f"SELECT TOP {limit} t1.*, t2.* FROM {table1} t1 INNER JOIN {table2} t2 ON t1.{join_col} = t2.{join_col}"
        else:
            return f"SELECT TOP {limit} t1.*, t2.* FROM {table1} t1 CROSS JOIN {table2} t2"

    def generate_aggregate_query(self):
        table_name = random.choice(self.tables)
        group_col = self._get_random_column(table_name)
        having_val = random.choice([1, 5, 10])
        
        sql = f"""
            SELECT TOP 100 {group_col}, COUNT(*) as ToplamKayit
            FROM {table_name}
            GROUP BY {group_col}
            HAVING COUNT(*) > {having_val}
            ORDER BY ToplamKayit DESC
        """
        return " ".join(sql.split())

    def get_random_load_query(self):
        scenario = random.choices(
            [self.generate_heavy_select, self.generate_join_query, self.generate_aggregate_query],
            weights=[0.50, 0.30, 0.20]
        )[0]
        return scenario()