using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace WinSecAnalyzer.Converters;

public class SuspiciousBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool suspicious && suspicious)
            return new SolidColorBrush(Color.FromRgb(255, 200, 200));
        return SystemColors.WindowBrush;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
