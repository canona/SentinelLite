using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace SentinelLite.App.Ui;

/// <summary>Đồng hồ điểm 0–100 vẽ bằng WPF Shapes (cung 270°), không dùng thư viện biểu đồ.</summary>
public sealed class ScoreGauge : Grid
{
    public static readonly DependencyProperty ScoreProperty = DependencyProperty.Register(
        nameof(Score), typeof(int?), typeof(ScoreGauge), new PropertyMetadata(null, (d, _) => ((ScoreGauge)d).Update()));

    public static readonly DependencyProperty LabelProperty = DependencyProperty.Register(
        nameof(Label), typeof(string), typeof(ScoreGauge), new PropertyMetadata(string.Empty, (d, _) => ((ScoreGauge)d).Update()));

    public static readonly DependencyProperty ValueBrushProperty = DependencyProperty.Register(
        nameof(ValueBrush), typeof(Brush), typeof(ScoreGauge), new PropertyMetadata(Palette.Accent, (d, _) => ((ScoreGauge)d).Update()));

    private const double Size = 200;
    private const double Thickness = 16;
    private const double StartAngle = 135;
    private const double SweepAngle = 270;
    private readonly Path _value;
    private readonly TextBlock _number;
    private readonly TextBlock _label;

    public ScoreGauge()
    {
        Width = Size;
        Height = Size;
        var track = new Path
        {
            Stroke = new SolidColorBrush(Color.FromRgb(0x2C, 0x3A, 0x48)),
            StrokeThickness = Thickness,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            Data = Arc(SweepAngle),
        };
        _value = new Path { StrokeThickness = Thickness, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round };
        _number = new TextBlock { FontSize = 48, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center };
        _label = new TextBlock { FontSize = 13, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, TextAlignment = TextAlignment.Center, TextWrapping = TextWrapping.Wrap, MaxWidth = 140 };
        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
        text.Children.Add(_number);
        text.Children.Add(_label);
        Children.Add(track);
        Children.Add(_value);
        Children.Add(text);
        Update();
    }

    public int? Score
    {
        get => (int?)GetValue(ScoreProperty);
        set => SetValue(ScoreProperty, value);
    }

    public string Label
    {
        get => (string)GetValue(LabelProperty);
        set => SetValue(LabelProperty, value);
    }

    public Brush ValueBrush
    {
        get => (Brush)GetValue(ValueBrushProperty);
        set => SetValue(ValueBrushProperty, value);
    }

    private void Update()
    {
        var score = Score;
        _value.Stroke = ValueBrush;
        _value.Data = score is { } s ? Arc(SweepAngle * Math.Clamp(s, 0, 100) / 100.0) : Geometry.Empty;
        _number.Text = score?.ToString(CultureInfo.InvariantCulture) ?? "—";
        _number.Foreground = ValueBrush;
        _label.Text = (score is null ? string.Empty : "/100\n") + Label;
        _label.Foreground = ValueBrush;
        AutomationPropertiesHelper.SetName(this, score is null ? "Chưa có điểm bảo mật" : $"Điểm bảo mật {score}/100, {Label}");
    }

    /// <summary>Cung tròn từ góc 135° theo chiều kim đồng hồ (trục y hướng xuống).</summary>
    internal static Geometry Arc(double sweep)
    {
        if (sweep <= 0.01)
        {
            return Geometry.Empty;
        }

        sweep = Math.Min(sweep, 359.9);
        const double r = (Size - Thickness) / 2;
        const double c = Size / 2;
        static Point At(double deg) => new(c + r * Math.Cos(deg * Math.PI / 180), c + r * Math.Sin(deg * Math.PI / 180));
        var figure = new PathFigure { StartPoint = At(StartAngle), IsClosed = false, IsFilled = false };
        figure.Segments.Add(new ArcSegment(At(StartAngle + sweep), new System.Windows.Size(r, r), 0, sweep > 180, SweepDirection.Clockwise, isStroked: true));
        var g = new PathGeometry([figure]);
        g.Freeze();
        return g;
    }
}

internal static class AutomationPropertiesHelper
{
    public static void SetName(DependencyObject o, string name) => System.Windows.Automation.AutomationProperties.SetName(o, name);
}
