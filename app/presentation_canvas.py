"""Render a self-contained 16:9 research exhibit as SVG."""

from html import escape
import math
import textwrap

PALETTES = {
    "Light": {"bg": "#f5f8fc", "surface": "#ffffff", "ink": "#14253c", "muted": "#465975",
              "line": "#cbd8e8", "accent": "#086c69", "warm": "#a24d1c",
              "series": ("#087b77", "#375bac", "#a44821", "#7651a4")},
    "Dark": {"bg": "#101925", "surface": "#172537", "ink": "#f3f7ff", "muted": "#b9c9e0",
             "line": "#405470", "accent": "#68dfc5", "warm": "#ffc48b",
             "series": ("#64dec3", "#97b6ff", "#ffb984", "#d5adf4")},
}


class Canvas:
    def __init__(self, title, theme, kicker, subtitle, source):
        self.title = title
        self.p = PALETTES[theme]
        self.parts = []
        self.rect(0, 0, 1920, 1080, self.p["bg"], 0)
        self.rect(76, 62, 88, 8, self.p["accent"], 4)
        self.text(76, 116, kicker.upper(), 28, color="accent", weight=700)
        self.text(76, 198, title, 69, weight=700)
        self.wrapped(76, 251, subtitle, 1768, 29, color="muted", limit=2)
        self.line(76, 987, 1844, 987)
        self.wrapped(76, 1028, source, 1470, 22, color="muted", limit=1)
        self.text(1844, 1028, "COMPSCI 565", 23, anchor="end", color="accent", weight=700)

    def rect(self, x, y, w, h, fill=None, corner=18, stroke=None):
        border = f' stroke="{stroke}" stroke-width="2"' if stroke else ""
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{corner}" '
                          f'fill="{fill or self.p["surface"]}"{border}/>')

    def line(self, x, y, b, c, color=None, *, width=2, dashed=False):
        dash = ' stroke-dasharray="12 10"' if dashed else ""
        self.parts.append(f'<path d="M{x},{y} L{b},{c}" fill="none" stroke="{color or self.p["line"]}" '
                          f'stroke-width="{width}"{dash}/>')

    def text(self, x, y, value, size=32, *, color="ink", weight=400, anchor="start"):
        label = escape(str(value))
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{self.p.get(color, color)}" text-anchor="{anchor}">{label}</text>')

    def wrapped(self, x, y, value, width, size=32, *, color="ink", weight=400, limit=5):
        lines = textwrap.wrap(str(value), max(5, int(width/(size*.54))), break_long_words=False,
                              break_on_hyphens=False)
        if len(lines) > limit:
            raise ValueError(f"Slide text needs {len(lines)} lines (limit {limit}): {value}")
        for i, line in enumerate(lines):
            self.text(x, y+i*size*1.25, line, size, color=color, weight=weight)

    def dot(self, x, y, fill, radius=10, outlined=False):
        stroke = f' stroke="{self.p["surface"]}" stroke-width="3"' if outlined else ""
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="{radius}" fill="{fill}"{stroke}/>')

    def footer(self, message):
        self.wrapped(76, 941, message, 1768, 25, color="muted", limit=2)

    def stats(self, stats, y=320):
        gap = 20
        width = (1768 - gap * (len(stats)-1)) / len(stats)
        for i, (label, value, sub) in enumerate(stats):
            x = 76+i*(width+gap)
            self.rect(x, y, width, 155)
            self.text(x+24, y+36, label, 25, color="muted", weight=700)
            value_size = 56 if len(str(value)) < 13 else 42
            self.text(x+24, y+101, value, value_size, color="accent", weight=700)
            self.wrapped(x+24, y+133, sub, width-45, 21, color="muted", limit=1)

    def cards(self, rows, *, y=320, columns=2, height=276):
        gap = 22
        width = (1768-gap*(columns-1))/columns
        for i, (label, detail) in enumerate(rows):
            x = 76+(i%columns)*(width+gap)
            pos = y+(i//columns)*(height+gap)
            self.rect(x, pos, width, height)
            self.text(x+26, pos+51, label, 34, weight=700)
            self.wrapped(x+26, pos+101, detail, width-52, 30, color="muted",
                         limit=max(1, math.floor((height-96)/37.5)+1))

    def table(self, headers, rows, *, x=76, y=320, w=1768, widths=None, font=28, row_height=70):
        widths = widths or [1/len(headers)]*len(headers)
        starts = [x]
        for width in widths[:-1]:
            starts.append(starts[-1]+width*w)
        self.rect(x, y, w, 57 + row_height * len(rows))
        self.rect(x, y, w, 57, self.p["line"], 12)
        for col, heading in zip(starts, headers, strict=True):
            self.text(col+19, y+38, heading, min(font, 25), weight=700)
        for i, row in enumerate(rows):
            pos = y+57+row_height*i
            if i:
                self.line(x+16, pos, x+w-16, pos)
            for j, value in enumerate(row):
                self.text(starts[j]+19, pos+row_height*.64, value, font, weight=700 if j==0 else 400)

    def chart(self, series, *, title, x_label, y_label, x_range, y_range, x_ticks, y_ticks,
              x=76, y=320, w=1768, h=560, mode="line", target=None):
        self.rect(x, y, w, h)
        self.text(x+30, y+51, title, 33, weight=700)
        left, right = x+145, x+w-68
        top, bottom = y+125, y+h-128
        def px(value):
            return left+(value-x_range[0])/(x_range[1]-x_range[0])*(right-left)
        def py(value):
            return bottom-(value-y_range[0])/(y_range[1]-y_range[0])*(bottom-top)
        for value, label in y_ticks:
            self.line(left, py(value), right, py(value))
            self.text(left-14, py(value)+8, label, 22, anchor="end", color="muted")
        for value, label in x_ticks:
            self.text(px(value), bottom+35, label, 22, anchor="middle", color="muted")
        if target is not None:
            self.line(px(target), top, px(target), bottom, self.p["warm"], dashed=True)
        self.text(left, top-18, y_label, 23, color="muted")
        self.text((left+right)/2, bottom+69, x_label, 24, anchor="middle", color="muted")
        legend_steps = (w-65)/max(1, len(series))
        for index, (name, points) in enumerate(series):
            color = self.p["series"][index % len(self.p["series"])]
            values = [(px(a), py(b)) for a, b in points if a is not None and b is not None]
            if mode == "line":
                for (a,b),(c,d) in zip(values, values[1:]):
                    self.line(a,b,c,d,color,width=5)
            for a,b in values:
                self.dot(a,b,color,8,True)
            legend = x+30+index*legend_steps
            self.dot(legend+9, y+h-25, color, 8)
            self.text(legend+25, y+h-17, name, 23, color="muted")

    def bars(self, models, metrics, labels):
        self.rect(76, 319, 1055, 559)
        self.text(106, 365, "Measured on the same rows", 33, weight=700)
        left, right, baseline = 160, 1080, 796
        chart_height = 355
        for value in (0, .25, .5, .75, 1):
            y = baseline-chart_height*value
            self.line(left, y, right, y)
            self.text(left-12, y+8, f"{value:.0%}", 21, anchor="end", color="muted")
        group_width = (right-left)/len(metrics)
        for index, metric in enumerate(metrics):
            center = left+(index+.5)*group_width
            bar_w = min(44, group_width/(len(models)+1))
            for i, model in enumerate(models.values()):
                value = model.get(metric)
                if value is not None:
                    h = chart_height*value
                    self.rect(center+(i-len(models)/2)*bar_w, baseline-h, bar_w-6, h, self.p["series"][i], 4)
            self.text(center, baseline+36, labels[metric], 23, anchor="middle", color="muted")

    def flow(self, nodes, *, supplements=()):
        gap = 25
        width = (1768-3*gap)/4
        for index, (title, summary) in enumerate(nodes):
            row, column = divmod(index, 4)
            x, y = 76+column*(width+gap), 328+row*206
            self.rect(x, y, width, 163, stroke=self.p["line"])
            self.text(x+18, y+40, title, 27, weight=700)
            self.wrapped(x+18, y+82, summary, width-36, 25, color="muted", limit=3)
            if column < 3 and index < len(nodes)-1:
                self.text(x+width+gap/2, y+88, "›", 37, color="accent", anchor="middle", weight=700)
            if column==3 and index < len(nodes)-1:
                self.text(x+width/2, y+194, "↓  Continue on next row", 19, color="accent", anchor="middle", weight=700)
        for label, description in supplements:
            self.rect(76, 751, 1768, 125, stroke=self.p["line"])
            self.text(105, 794, label, 30, color="accent", weight=700)
            self.wrapped(105, 834, description, 1690, 26, color="muted", limit=2)

    def svg(self):
        return (f'<svg id="exhibit" xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" '
                f'viewBox="0 0 1920 1080" role="img" aria-label="{escape(self.title, quote=True)}" '
                f'font-family="Arial, Helvetica, sans-serif">{"".join(self.parts)}</svg>')
