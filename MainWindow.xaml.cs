using System.Windows;
using WinSecAnalyzer.ViewModels;

namespace WinSecAnalyzer;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }
}
